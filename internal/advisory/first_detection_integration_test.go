package advisory

import (
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/patchcompliance"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
)

func (fixture *overdueFixture) sweepTransitions(cutoff time.Time, batch int) int64 {
	fixture.t.Helper()
	var swept int64
	if err := fixture.harness.ApplicationPool().QueryRow(fixture.ctx, `SELECT sweep_advisory_finding_transitions($1, $2)`, cutoff, batch).Scan(&swept); err != nil {
		fixture.t.Fatal(err)
	}
	return swept
}

func (fixture *overdueFixture) wantTransitions(want ...string) {
	fixture.t.Helper()
	rows, err := fixture.harness.ApplicationPool().Query(fixture.ctx, `SELECT advisory_id || ' ' || transition_kind FROM advisory_finding_transitions ORDER BY transition_sequence`)
	if err != nil {
		fixture.t.Fatal(err)
	}
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || !slices.Equal(got, want) {
		fixture.t.Fatalf("transitions = %v, %v; want %v", got, err, want)
	}
}

func TestTransitionSweepKeepsLatestDetectionAndPrunesResolvedHistoryInBatches(t *testing.T) {
	t.Parallel()
	fixture := newOverdueFixture(t, "transition-sweep-device")
	fixture.refresh(map[string]string{"OSV-A": "CRITICAL"})
	fixture.refresh(nil)
	fixture.refresh(map[string]string{"OSV-B": "CRITICAL"})
	fixture.wantTransitions("OSV-A detected", "OSV-A resolved", "OSV-B detected")

	// Even if the resolution sorts before the detection by age, it must
	// never be pruned first and make the closed finding look open again.
	if _, err := fixture.harness.MigrationPool().Exec(fixture.ctx, `UPDATE advisory_finding_transitions SET occurred_at = occurred_at - interval '1 day' WHERE transition_kind = 'resolved'`); err != nil {
		t.Fatal(err)
	}
	cutoff := time.Now().Add(time.Hour)
	if swept := fixture.sweepTransitions(cutoff, 1); swept != 1 {
		t.Fatalf("first batch = %d, want 1", swept)
	}
	fixture.wantTransitions("OSV-A resolved", "OSV-B detected")
	if swept := fixture.sweepTransitions(cutoff, 1); swept != 1 {
		t.Fatalf("second batch = %d, want 1", swept)
	}
	fixture.wantTransitions("OSV-B detected")
	if swept := fixture.sweepTransitions(cutoff, 1); swept != 0 {
		t.Fatalf("third batch = %d, want 0", swept)
	}
}

func TestContinuousFindingBecomesOverdueAtOriginalDeadlineAfterShortRetention(t *testing.T) {
	t.Parallel()
	fixture := newOverdueFixture(t, "transition-deadline-device")
	const deadlineDays = 12
	fixture.setDeadline("critical", 15, deadlineDays)
	findings := map[string]string{"OSV-A": "CRITICAL"}
	fixture.refresh(findings)
	// Age the one real detection to day ten in the scratch database. A
	// five-day retention then reaches it before its twelve-day deadline.
	var detectedAt time.Time
	if err := fixture.harness.MigrationPool().QueryRow(fixture.ctx, `UPDATE advisory_finding_transitions SET occurred_at = occurred_at - interval '10 days' WHERE advisory_id = 'OSV-A' RETURNING occurred_at`).Scan(&detectedAt); err != nil {
		t.Fatal(err)
	}
	pool := fixture.harness.ApplicationPool()
	if err := retention.NewRuntimePolicyService(pool, nil).Ensure(fixture.ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(fixture.ctx, `UPDATE advisory_finding_transition_retention SET retention_days = 5, updated_at = clock_timestamp() WHERE id`); err != nil {
		t.Fatal(err)
	}
	cutoff, swept, err := retention.NewService(pool, nil).SweepFindingTransitions(fixture.ctx, 100)
	if err != nil || !detectedAt.Before(cutoff) {
		t.Fatalf("sweep cutoff = %s, error %v; want a cutoff after the original detection %s", cutoff, err, detectedAt)
	}
	fixture.refresh(findings)
	fixture.wantTransitions("OSV-A detected")
	tx, err := fixture.harness.ApplicationPool().Begin(fixture.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(fixture.ctx) }()
	deadline := detectedAt.Add(deadlineDays * 24 * time.Hour)
	before, err := patchcompliance.LoadOverdue(fixture.ctx, tx, deadline.Add(-time.Second))
	if err != nil || len(before.Findings) != 0 {
		t.Fatalf("overdue before original deadline: %+v, %v", before.Findings, err)
	}
	at, err := patchcompliance.LoadOverdue(fixture.ctx, tx, deadline)
	if err != nil || len(at.Findings) != 1 || at.Findings[0].AdvisoryID != "OSV-A" || !at.Findings[0].DetectedAt.Equal(detectedAt) || !at.Findings[0].DeadlineAt.Equal(deadline) {
		t.Fatalf("overdue at original deadline %s: %+v, %v", deadline, at.Findings, err)
	}
	if swept != 0 {
		t.Fatalf("swept %d open detection rows", swept)
	}
}

func TestFindingReadersDistinguishRetainedDetectionFromReopening(t *testing.T) {
	t.Parallel()
	fixture := newOverdueFixture(t, "transition-reopen-device")
	pool := fixture.harness.ApplicationPool()
	reader := NewReadService(pool, 10)
	session := auth.Session{ID: fixture.session, UserID: fixture.owner, Scope: authz.GeneralSession}
	read := func() ([]patchcompliance.OpenFinding, []FindingTransition) {
		t.Helper()
		var current []patchcompliance.OpenFinding
		if err := store.WithTx(fixture.ctx, pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
			var err error
			current, err = patchcompliance.LoadOpenFindings(fixture.ctx, tx)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		page, err := reader.FindingTransitions(fixture.ctx, session, FindingTransitionQuery{State: transitionDetected})
		if err != nil || page.Truncated {
			t.Fatalf("detection history truncated = %t, error = %v", page.Truncated, err)
		}
		return current, page.Items
	}
	wantDetection := func(at time.Time) {
		t.Helper()
		current, history := read()
		if len(current) != 1 || current[0].DeviceID.String() != fixture.deviceID || current[0].AdvisoryID != "OSV-A" ||
			!current[0].FirstDetectionKnown || !current[0].DetectedAt.Equal(at) {
			t.Fatalf("current findings = %+v; want one OSV-A with known first detection at %s", current, at)
		}
		if len(history) != 1 || history[0].AdvisoryID != "OSV-A" || history[0].Identity != "homebrew/core/curl" ||
			history[0].AffectedDevices != 1 || !history[0].OccurredAt.Equal(at) {
			t.Fatalf("detection history = %+v; want one OSV-A detection at %s", history, at)
		}
	}

	findings := map[string]string{"OSV-A": "HIGH"}
	first := fixture.refresh(findings).ProviderAsOf
	// Put the open detection on the old side of the strict cutoff without
	// a sleep or a wall clock independent of the refresh.
	fixture.sweepTransitions(first.Add(time.Microsecond), 1)
	fixture.refresh(findings)
	wantDetection(first)

	closed := fixture.refresh(nil).ProviderAsOf
	// One batch removes the old detection, leaving the resolution in place.
	if swept := fixture.sweepTransitions(closed.Add(time.Microsecond), 1); swept != 1 {
		t.Fatalf("pruning the closed detection swept %d rows, want one", swept)
	}
	if current, history := read(); len(current) != 0 || len(history) != 0 {
		t.Fatalf("after pruning the closed detection: current = %+v, history = %+v; want neither", current, history)
	}
	reopened := fixture.refresh(findings).ProviderAsOf
	if !reopened.After(first) {
		t.Fatalf("reopening time %s is not later than first detection %s", reopened, first)
	}
	if swept := fixture.sweepTransitions(reopened.Add(time.Microsecond), 1); swept != 1 {
		t.Fatalf("pruning the previous resolution swept %d rows, want one", swept)
	}
	wantDetection(reopened)
}

func TestPreviouslySweptFindingDoesNotAppearAsNewDetection(t *testing.T) {
	t.Parallel()
	fixture := newOverdueFixture(t, "transition-legacy-device")
	findings := map[string]string{"OSV-A": "CRITICAL"}
	fixture.refresh(findings)
	// Simulate a pre-step refresh and the old sweep in this scratch database.
	pool := fixture.harness.MigrationPool()
	if _, err := pool.Exec(fixture.ctx, `UPDATE advisory_refreshes SET transition_retention_protected = false`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(fixture.ctx, `DELETE FROM advisory_finding_transitions`); err != nil {
		t.Fatal(err)
	}
	reader := NewReadService(fixture.harness.ApplicationPool(), 10)
	session := auth.Session{ID: fixture.session, UserID: fixture.owner, Scope: authz.GeneralSession}
	wantHistory := func(want int) {
		t.Helper()
		page, err := reader.FindingTransitions(fixture.ctx, session, FindingTransitionQuery{State: transitionDetected})
		if err != nil || len(page.Items) != want {
			t.Fatalf("detection history = %+v, %v; want %d items", page, err, want)
		}
	}
	fixture.refresh(findings)
	fixture.refresh(findings)
	fixture.wantTransitions("OSV-A detected")
	wantHistory(0)

	fixture.refresh(nil)
	tx, err := fixture.harness.ApplicationPool().Begin(fixture.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(fixture.ctx) }()
	resolved, err := patchcompliance.LoadResolvedFindings(fixture.ctx, tx, time.Now().Add(-time.Hour), time.Now().Add(time.Hour))
	if err != nil || len(resolved) != 1 || resolved[0].Outcome != patchcompliance.OutcomeInsufficientEvidence || !resolved[0].DetectedAt.IsZero() {
		t.Fatalf("resolution = %+v, %v; want incomplete evidence without a detection time", resolved, err)
	}
	fixture.refresh(findings)
	fixture.wantTransitions("OSV-A detected", "OSV-A resolved", "OSV-A detected")
	wantHistory(1)
}
