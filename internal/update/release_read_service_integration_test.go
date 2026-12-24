package update

import (
	"context"
	"errors"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-protocol/go/endpointupdate"
)

func TestServiceListsReleaseSummariesWithBoundCountsAndQueryCursor(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()

	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	admin := seedUpdateHumanSession(ctx, t, harness, authz.Admin)
	auditor := seedUpdateHumanSession(ctx, t, harness, authz.Auditor)
	operator := seedUpdateHumanSession(ctx, t, harness, authz.Operator)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
	service.pageItems = 2

	first, err := service.CreateRelease(ctx, owner, VariantTest, updateManifests(t, "1.0.0"))
	if err != nil {
		t.Fatal(err)
	}
	for range []Ring{RingCanary, RingEarly, RingBroad} {
		if _, err := service.Promote(ctx, owner, first.ID); err != nil {
			t.Fatal(err)
		}
	}
	second, err := service.CreateRelease(ctx, owner, VariantTest, updateManifests(t, "2.0.0"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Halt(ctx, owner, second.ID); err != nil {
		t.Fatal(err)
	}
	third, err := service.CreateRelease(ctx, owner, VariantTest, updateManifests(t, "3.0.0"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		UPDATE endpoint_update_releases
		SET created_at = CASE id WHEN $1 THEN clock_timestamp() - interval '3 hours' WHEN $2 THEN clock_timestamp() - interval '2 hours' ELSE clock_timestamp() - interval '1 hour' END
		WHERE id IN ($1, $2, $3)`, first.ID, second.ID, third.ID); err != nil {
		t.Fatal(err)
	}
	var manifestID string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT manifest_id::text FROM endpoint_update_release_manifests WHERE release_id = $1 AND ring = 'canary'`, third.ID).Scan(&manifestID); err != nil {
		t.Fatal(err)
	}
	for _, state := range []string{"assigned", "staged", "applied", "failed"} {
		device := seedUpdateDevice(ctx, t, harness)
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO endpoint_update_assignments
			(release_id, device_id, ring, manifest_id, endpoint_update_variant, state, last_refusal_stage, last_refusal_cause, refusal_count, first_refused_at, last_refused_at, failure_stage, failure_cause, assigned_at, updated_at)
			VALUES ($1, $2, 'canary', $3, 'test', $4,
				CASE WHEN $4 = 'assigned' THEN 'admission' END, CASE WHEN $4 = 'assigned' THEN 'signature-mismatch' END, CASE WHEN $4 = 'assigned' THEN 1 ELSE 0 END,
				CASE WHEN $4 = 'assigned' THEN clock_timestamp() END, CASE WHEN $4 = 'assigned' THEN clock_timestamp() END,
				CASE WHEN $4 = 'failed' THEN 'apply' END, CASE WHEN $4 = 'failed' THEN 'installer-failed' END, clock_timestamp(), clock_timestamp())`, third.ID, device.id, manifestID, state); err != nil {
			t.Fatal(err)
		}
	}

	page, err := service.ListReleases(ctx, admin, ReleaseQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Items) != 2 || page.Items[0].ID != third.ID || page.Items[1].ID != second.ID || page.NextCursor == nil {
		t.Fatalf("first page = %#v", page)
	}
	canary := page.Items[0].Rings.Canary
	if canary.Counts != (AssignmentCounts{Assigned: 1, Staged: 1, Applied: 1, Failed: 1}) ||
		canary.FailureRatio.BasisPoints != 5000 || canary.FailureRatio.LimitBasisPoints != service.limits.AutomaticHaltFailureRatioBasisPoints ||
		canary.FailureRatio.Denominator != service.limits.FailureRatioBasisPointsDenominator || canary.StuckCount != 1 ||
		len(canary.TerminalFailureCauses) != 1 || canary.TerminalFailureCauses[0] != (FailureCauseCount{Cause: endpointupdate.FailureCauseV1InstallerFailed, Count: 1}) ||
		len(canary.LastRefusalCauses) != 1 || canary.LastRefusalCauses[0] != (FailureCauseCount{Cause: endpointupdate.FailureCauseV1SignatureMismatch, Count: 1}) {
		t.Fatalf("canary projection = %#v", canary)
	}
	if page.Items[0].Rings.Early.Counts != (AssignmentCounts{}) || page.Items[0].Rings.Broad.Counts != (AssignmentCounts{}) {
		t.Fatalf("empty ring counts were not closed: %#v", page.Items[0].Rings)
	}
	auditorPage, err := service.ListReleases(ctx, auditor, ReleaseQuery{})
	if err != nil || len(auditorPage.Items) != len(page.Items) {
		t.Fatalf("auditor release read = (%#v, %v), want same readable page", auditorPage, err)
	}
	if _, err := service.CreateRelease(ctx, auditor, VariantTest, updateManifests(t, "4.9.0")); !errors.Is(err, ErrForbidden) {
		t.Fatalf("auditor release mutation error = %v, want %v", err, ErrForbidden)
	}

	// The snapshot excludes releases created after page one and the keyset
	// boundary cannot duplicate either item already emitted.
	if _, err := service.Halt(ctx, owner, third.ID); err != nil {
		t.Fatal(err)
	}
	fourth, err := service.CreateRelease(ctx, owner, VariantTest, updateManifests(t, "4.0.0"))
	if err != nil {
		t.Fatal(err)
	}
	next, err := service.ListReleases(ctx, admin, ReleaseQuery{Sort: ReleaseSortCreatedAt, Direction: SortDescending, Cursor: *page.NextCursor})
	if err != nil || len(next.Items) != 1 || next.Items[0].ID != first.ID || next.NextCursor != nil {
		t.Fatalf("next page = %#v error=%v", next, err)
	}
	filtered, err := service.ListReleases(ctx, owner, ReleaseQuery{Search: "4.0", State: ReleaseStateActive, Sort: ReleaseSortVersion, Direction: SortAscending})
	if err != nil || len(filtered.Items) != 1 || filtered.Items[0].ID != fourth.ID {
		t.Fatalf("filtered page = %#v error=%v", filtered, err)
	}
	if _, err := service.ListReleases(ctx, owner, ReleaseQuery{Sort: ReleaseSortCreatedAt, Direction: SortDescending, Cursor: *page.NextCursor}); err != nil {
		t.Fatalf("portable cursor read failed: %v", err)
	}
	if _, err := service.ListReleases(ctx, admin, ReleaseQuery{Search: "1.0", Sort: ReleaseSortCreatedAt, Direction: SortDescending, Cursor: *page.NextCursor}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("cross-query cursor error = %v, want %v", err, ErrInvalidInput)
	}
	if _, err := service.ListReleases(ctx, operator, ReleaseQuery{}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator read error = %v, want %v", err, ErrForbidden)
	}
}

func TestServiceReadsRefusalStateSeparatelyFromQuietAssignment(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()
	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)

	release, err := service.CreateRelease(ctx, owner, VariantTest, updateManifests(t, "1.2.3"))
	if err != nil {
		t.Fatal(err)
	}
	quiet := seedUpdateDevice(ctx, t, harness)
	stuck := seedUpdateDevice(ctx, t, harness)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO endpoint_update_assignments
		(release_id, device_id, ring, manifest_id, endpoint_update_variant, state, last_refusal_stage, last_refusal_cause, refusal_count, first_refused_at, last_refused_at, assigned_at, updated_at)
		SELECT $1, device_id, 'canary', manifest_id, endpoint_update_variant, 'assigned', refusal_stage, refusal_cause, refusal_count,
			CASE WHEN refusal_count > 0 THEN clock_timestamp() END, CASE WHEN refusal_count > 0 THEN clock_timestamp() END, clock_timestamp(), clock_timestamp()
		FROM (VALUES ($2::uuid, NULL::text, NULL::text, 0::bigint), ($3::uuid, 'admission', 'manifest-expired', 3::bigint)) AS devices(device_id, refusal_stage, refusal_cause, refusal_count)
		CROSS JOIN endpoint_update_release_manifests WHERE release_id = $1 AND ring = 'canary'`, release.ID, quiet.id, stuck.id); err != nil {
		t.Fatal(err)
	}

	quietAssignment, err := service.GetDeviceUpdateAssignment(ctx, owner, quiet.id)
	if err != nil || quietAssignment == nil || quietAssignment.RefusalCount != 0 || quietAssignment.LastRefusalStage != nil || quietAssignment.LastRefusalCause != nil {
		t.Fatalf("quiet assignment = (%#v, %v)", quietAssignment, err)
	}
	stuckAssignment, err := service.GetDeviceUpdateAssignment(ctx, owner, stuck.id)
	if err != nil || stuckAssignment == nil || stuckAssignment.State != "assigned" || stuckAssignment.RefusalCount != 3 ||
		stuckAssignment.LastRefusalStage == nil || string(*stuckAssignment.LastRefusalStage) != "admission" ||
		stuckAssignment.LastRefusalCause == nil || string(*stuckAssignment.LastRefusalCause) != "manifest-expired" {
		t.Fatalf("stuck assignment = (%#v, %v)", stuckAssignment, err)
	}
}

func TestServiceReleaseCursorCannotForgeOrOutliveItsStateFilter(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()
	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
	service.pageItems = 1

	first, err := service.CreateRelease(ctx, owner, VariantTest, updateManifests(t, "1.0.0"))
	if err != nil {
		t.Fatal(err)
	}
	for range []Ring{RingCanary, RingEarly, RingBroad} {
		if _, err := service.Promote(ctx, owner, first.ID); err != nil {
			t.Fatal(err)
		}
	}
	second, err := service.CreateRelease(ctx, owner, VariantTest, updateManifests(t, "2.0.0"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		UPDATE endpoint_update_rollout_rings
		SET state = CASE ring WHEN 'canary' THEN 'active' ELSE 'pending' END
		WHERE release_id = $1`, first.ID); err != nil {
		t.Fatal(err)
	}

	page, err := service.ListReleases(ctx, owner, ReleaseQuery{State: ReleaseStateActive})
	if err != nil || len(page.Items) != 1 || page.Items[0].ID != second.ID || page.NextCursor == nil {
		t.Fatalf("active first page = %#v, error=%v", page, err)
	}

	// The state predicate is authoritative on every load. A remaining release
	// that halts after page one must never be returned by the active continuation.
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE endpoint_update_rollout_rings SET state = 'halted' WHERE release_id = $1`, first.ID); err != nil {
		t.Fatal(err)
	}
	continued, err := service.ListReleases(ctx, owner, ReleaseQuery{State: ReleaseStateActive, Sort: ReleaseSortCreatedAt, Direction: SortDescending, Cursor: *page.NextCursor})
	if err != nil || len(continued.Items) != 0 || continued.NextCursor != nil {
		t.Fatalf("active continuation after halt = %#v, error=%v", continued, err)
	}

	// A caller may choose an arbitrary canonical keyset coordinate. It remains
	// position only: it cannot name a result or bypass the active-state filter.
	forged := encodeReleaseCursor(releaseCursor{
		Query: ReleaseQuery{State: ReleaseStateActive, Sort: ReleaseSortCreatedAt, Direction: SortDescending},
		ID:    "55555555-5555-4555-8555-555555555555", SortValue: "9999-12-31T23:59:59Z",
		SnapshotCreatedAt: page.Items[0].CreatedAt.Format("2006-01-02T15:04:05.999999999Z07:00"), SnapshotID: page.Items[0].ID,
	})
	forgedPage, err := service.ListReleases(ctx, owner, ReleaseQuery{State: ReleaseStateActive, Sort: ReleaseSortCreatedAt, Direction: SortDescending, Cursor: forged})
	if err != nil {
		t.Fatal(err)
	}
	if len(forgedPage.Items) != 1 || forgedPage.Items[0].ID != second.ID {
		t.Fatalf("forged active cursor page = %#v, want only active release %s", forgedPage, second.ID)
	}
	for _, item := range forgedPage.Items {
		if item.ID == first.ID || item.State != ReleaseStateActive {
			t.Fatalf("forged active cursor returned out-of-filter release: %#v", item)
		}
	}
}

func TestServiceReleaseRetainedSortsRemainCompleteAcrossMutableUpdates(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()
	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)
	service.pageItems = 2

	releases := make([]Release, 0, 4)
	for _, version := range []string{"1.0.0", "2.0.0", "3.0.0", "4.0.0"} {
		release, err := service.CreateRelease(ctx, owner, VariantTest, updateManifests(t, version))
		if err != nil {
			t.Fatal(err)
		}
		releases = append(releases, release)
		for range []Ring{RingCanary, RingEarly, RingBroad} {
			if _, err := service.Promote(ctx, owner, release.ID); err != nil {
				t.Fatal(err)
			}
		}
		device := seedUpdateDevice(ctx, t, harness)
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO endpoint_update_assignments
			(release_id, device_id, ring, manifest_id, endpoint_update_variant, state, assigned_at, updated_at)
			SELECT $1, $2, 'canary', manifest_id, endpoint_update_variant, 'assigned', clock_timestamp(), clock_timestamp()
			FROM endpoint_update_release_manifests WHERE release_id=$1 AND ring='canary'`, release.ID, device.id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE endpoint_update_releases SET created_at = CASE release_version
		WHEN '1.0.0' THEN '2026-08-08T10:00:00Z'::timestamptz
		WHEN '2.0.0' THEN '2026-08-08T11:00:00Z'::timestamptz
		WHEN '3.0.0' THEN '2026-08-08T12:00:00Z'::timestamptz
		ELSE '2026-08-08T13:00:00Z'::timestamptz END`); err != nil {
		t.Fatal(err)
	}

	for _, sortKey := range []ReleaseSort{ReleaseSortCreatedAt, ReleaseSortVersion} {
		for _, direction := range []SortDirection{SortAscending, SortDescending} {
			t.Run(string(sortKey)+"-"+string(direction), func(t *testing.T) {
				if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE endpoint_update_rollout_rings SET state = CASE ring
					WHEN 'canary' THEN 'active' ELSE 'pending' END`); err != nil {
					t.Fatal(err)
				}
				if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE endpoint_update_assignments SET state='assigned', failure_stage=NULL, failure_cause=NULL`); err != nil {
					t.Fatal(err)
				}
				query := ReleaseQuery{Sort: sortKey, Direction: direction}
				first, err := service.ListReleases(ctx, owner, query)
				if err != nil || len(first.Items) != 2 || first.NextCursor == nil {
					t.Fatalf("first ListReleases() = (%#v, %v), want two items and continuation", first, err)
				}
				if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE endpoint_update_rollout_rings SET state='halted'`); err != nil {
					t.Fatal(err)
				}
				if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE endpoint_update_assignments SET state='failed', failure_stage='apply', failure_cause='installer-failed'`); err != nil {
					t.Fatal(err)
				}
				query.Cursor = *first.NextCursor
				second, err := service.ListReleases(ctx, owner, query)
				if err != nil || len(second.Items) != 2 || second.NextCursor != nil {
					t.Fatalf("continued ListReleases() = (%#v, %v), want final two items", second, err)
				}
				seen := make(map[string]bool, len(releases))
				for _, page := range [][]ReleaseSummary{first.Items, second.Items} {
					for _, release := range page {
						if seen[release.ID] {
							t.Fatalf("duplicate release %s across pages", release.ID)
						}
						seen[release.ID] = true
					}
				}
				for _, release := range releases {
					if !seen[release.ID] {
						t.Fatalf("release %s omitted across pages: %#v %#v", release.ID, first, second)
					}
				}
			})
		}
	}
}

func TestServiceReadsOneReleaseWithBoundedTransitionHistory(t *testing.T) {
	t.Parallel()
	harness := startEndpointUpdateServiceSchema(t)
	ctx := context.Background()
	owner := seedUpdateHumanSession(ctx, t, harness, authz.Owner)
	service := NewService(harness.ApplicationPool(), audit.NewPostgresAppender(), acceptUpdateManifest, acceptUpdateRollback)

	release, err := service.CreateRelease(ctx, owner, VariantTest, updateManifests(t, "4.0.0"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.Halt(ctx, owner, release.ID); err != nil {
		t.Fatal(err)
	}
	detail, err := service.GetRelease(ctx, owner, release.ID)
	if err != nil {
		t.Fatal(err)
	}
	if detail.ID != release.ID || detail.Version != "4.0.0" || detail.State != ReleaseStateHalted || len(detail.TransitionHistory) != 3 {
		t.Fatalf("detail = %#v", detail)
	}
	for _, entry := range detail.TransitionHistory {
		if entry.Reason != "manual-halt" || entry.ActorUserID == nil || *entry.ActorUserID != owner.UserID || entry.OccurredAt.IsZero() {
			t.Fatalf("transition = %#v", entry)
		}
	}
	if _, err := service.GetRelease(ctx, owner, "55555555-5555-4555-8555-555555555555"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing release error = %v, want %v", err, ErrNotFound)
	}
}
