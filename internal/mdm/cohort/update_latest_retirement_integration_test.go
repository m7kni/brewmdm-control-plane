package cohort

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const (
	latestDeadlineA = "2030-01-02T17:00:00"
	latestDeadlineB = "2030-01-01T17:00:00"
)

// latestRecordFixture stores a server intent and one hardware-group record
// for the publication fixture's Mac, accepting latestDeadlineA.
func latestRecordFixture(ctx context.Context, t *testing.T, h *testdb.Harness, enrolment uuid.UUID) {
	t.Helper()
	pool := h.ApplicationPool()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	intent := softwareupdate.LatestIntent{DelayDays: 1, DeadlineTime: "17:00:00", MajorUpgrades: softwareupdate.MajorUpgradesInclude}
	if err = softwareupdate.SetLatestIntent(ctx, tx, "server", intent, uuid.Nil, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO mdm_update_latest_group_resolutions(role,group_key,hardware,device_ids,resolved_os_version,resolved_target_build,resolved_builds,resolved_posting_date,resolved_anchor_date,resolved_delay_days,resolved_release_age_days,resolved_local_deadline,resolved_at)
 VALUES('server','27.1',ARRAY['J700AP'],ARRAY[$1],'27.1',NULL,ARRAY['27B100'],'2026-10-01','2026-10-01',1,1,$2,clock_timestamp())`, enrolment.String(), latestDeadlineA); err != nil {
		t.Fatal(err)
	}
}

func latestAccept(ctx context.Context, t *testing.T, h *testdb.Harness, deadline string) {
	t.Helper()
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_update_latest_group_resolutions SET resolved_local_deadline=$1 WHERE role='server'`, deadline); err != nil {
		t.Fatal(err)
	}
}

func latestDeclarationExists(ctx context.Context, t *testing.T, h *testdb.Harness, id string) bool {
	t.Helper()
	var exists bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_declarations WHERE id=$1)`, id).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	return exists
}

// BMC-0447 AC1: prepare reuses the group's declaration that already carries
// the accepted target (the published one first), creates one only for a new
// target, and retires each superseded declaration that no link references and
// no cohort revision ever carried. A declaration that reached devices is kept
// and is reused when its target comes back.
func TestLatestPrepareReusesMatchingDeclarationsAndRetiresUnpublishedOnes(t *testing.T) {
	t.Parallel()
	s, h, owner, _, enrolment := publicationFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	pool := h.ApplicationPool()
	latestRecordFixture(ctx, t, h, enrolment)
	prepare := func(label string) LatestPublication {
		t.Helper()
		prepared, err := s.PrepareLatestPublication(ctx, owner, "server", "27.1")
		if err != nil || !prepared.Preview.Publishable {
			t.Fatalf("%s: prepare = %+v (%v)", label, prepared, err)
		}
		return prepared
	}

	published := prepare("A")
	if _, err := s.Publish(ctx, owner, published.Preview.ID, ""); err != nil {
		t.Fatal(err)
	}
	x := published.DeclarationID

	// A to B (prepared, never published) and back to A: the published
	// declaration is reused, and the unpublished B declaration is retired.
	latestAccept(ctx, t, h, latestDeadlineB)
	y := prepare("A to B").DeclarationID
	if y == x {
		t.Fatal("a new target reused the published declaration")
	}
	latestAccept(ctx, t, h, latestDeadlineA)
	back := prepare("B back to A")
	if back.DeclarationID != x || back.Preview.Counts.Unchanged != 1 || back.Preview.Counts.Change != 0 {
		t.Fatalf("A to B to A = %+v, want the published declaration %s unchanged", back, x)
	}
	if latestDeclarationExists(ctx, t, h, y) {
		t.Fatal("the superseded, never-published B declaration was not retired")
	}
	if !latestDeclarationExists(ctx, t, h, x) {
		t.Fatal("the published declaration was retired")
	}

	// A prepared but unpublished declaration whose payload equals the
	// published one (what a prepare before reuse could leave on the link)
	// yields to the published declaration, and is then retired.
	var copyPayload []byte
	if err := pool.QueryRow(ctx, `SELECT r.payload::text FROM mdm_declarations d JOIN mdm_declaration_revisions r ON r.id=d.current_revision_id WHERE d.id=$1`, x).Scan(&copyPayload); err != nil {
		t.Fatal(err)
	}
	var duplicate uuid.UUID
	if err := inLatestTx(ctx, t, h, func(tx pgx.Tx) error {
		created, createErr := declarative.CreateCohortUpdateSourceTx(ctx, tx, uuid.MustParse(owner.UserID), declarative.CohortUpdateSourcePrefix+"server."+uuid.NewString(), copyPayload)
		if createErr != nil {
			return createErr
		}
		duplicate = created
		_, updateErr := tx.Exec(ctx, `UPDATE mdm_update_latest_group_links SET declaration_id=$1,updated_at=clock_timestamp() WHERE role='server'`, created)
		return updateErr
	}); err != nil {
		t.Fatal(err)
	}
	if again := prepare("unpublished copy of the published target"); again.DeclarationID != x || again.Preview.Counts.Unchanged != 1 {
		t.Fatalf("prepare with an unpublished copy on the link = %+v, want %s", again, x)
	}
	if latestDeclarationExists(ctx, t, h, duplicate.String()) {
		t.Fatal("the unpublished copy was not retired")
	}

	// B published, then A again: both reached devices, both are kept, and A's
	// declaration is reused from the workload's history.
	latestAccept(ctx, t, h, latestDeadlineB)
	b := prepare("A to B, published")
	if _, err := s.Publish(ctx, owner, b.Preview.ID, ""); err != nil {
		t.Fatal(err)
	}
	// A's deadline is later than the delivered B's, so the cohort deadline
	// floor names the extension and holds the preview until it is
	// acknowledged; reuse leaves that rule unchanged.
	latestAccept(ctx, t, h, latestDeadlineA)
	history, err := s.PrepareLatestPublication(ctx, owner, "server", "27.1")
	if err != nil || history.DeclarationID != x || len(history.Preview.DeadlineExtensions) != 1 || history.Preview.DeadlineExtensions[0].After != latestDeadlineA {
		t.Fatalf("A to published B to A = %+v (%v), want %s with the deadline extension named", history, err, x)
	}
	if !latestDeclarationExists(ctx, t, h, b.DeclarationID) {
		t.Fatal("a delivered, superseded declaration was retired")
	}
	var reserved int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_declarations WHERE starts_with(identifier,$1)`, declarative.CohortUpdateSourcePrefix).Scan(&reserved); err != nil || reserved != 2 {
		t.Fatalf("reserved declarations = %d (%v), want the two published targets", reserved, err)
	}
}

// The retirement is bounded per call, scoped to one cohort role, refuses a
// malformed request, and is the only path that removes a declaration
// revision: the application role cannot delete one, even naming it in the
// guard's setting.
func TestLatestDeclarationRetirementIsBoundedScopedAndTheOnlyRevisionDelete(t *testing.T) {
	t.Parallel()
	_, h, owner, _, _ := publicationFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	pool := h.ApplicationPool()
	payload := []byte(`{"TargetOSVersion":"27.1","TargetLocalDateTime":"` + latestDeadlineA + `"}`)
	create := func(role string) uuid.UUID {
		t.Helper()
		var id uuid.UUID
		if err := inLatestTx(ctx, t, h, func(tx pgx.Tx) error {
			created, err := declarative.CreateCohortUpdateSourceTx(ctx, tx, uuid.MustParse(owner.UserID), declarative.CohortUpdateSourcePrefix+role+"."+uuid.NewString(), payload)
			id = created
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return id
	}
	servers := []uuid.UUID{create("server"), create("server"), create("server")}
	laptop := create("laptop")
	sealedServer, sealedRow := create("server"), uuid.New()
	// Retirement only reads the row's declaration ID. Seed inert bytes rather
	// than a protected header or a payload reference that a reader could use.
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_declaration_protected_values (id, declaration_id, dek_generation, aad_version, nonce, ciphertext, tag)
VALUES ($1, $2, 1, 1, $3, $4, $5)`, sealedRow, sealedServer, make([]byte, 12), []byte{0}, make([]byte, 16)); err != nil {
		t.Fatalf("seed synthetic sealed row: %v", err)
	}
	requireSealedRow := func(t *testing.T) {
		t.Helper()
		var kept bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM mdm_declaration_protected_values WHERE id=$1 AND declaration_id=$2)`, sealedRow, sealedServer).Scan(&kept); err != nil || !kept {
			t.Fatalf("sealed row kept = %t (%v), want true", kept, err)
		}
	}

	var revision uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT current_revision_id FROM mdm_declarations WHERE id=$1`, servers[0]).Scan(&revision); err != nil {
		t.Fatal(err)
	}
	if err := inLatestTx(ctx, t, h, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT set_config('brewmdm.retiring_declaration',$1,true)`, servers[0].String()); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM mdm_declaration_revisions WHERE id=$1`, revision)
		return err
	}); err == nil {
		t.Fatal("the application role deleted a declaration revision")
	}
	if err := inLatestTx(ctx, t, h, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM mdm_declarations WHERE id=$1`, servers[0])
		return err
	}); err == nil {
		t.Fatal("the application role deleted a declaration")
	}
	if _, err := h.AdminPool().Exec(ctx, `DELETE FROM mdm_declaration_revisions WHERE id=$1`, revision); err == nil {
		t.Fatal("a revision delete outside the retirement passed the append-only guard")
	}

	for _, bad := range []struct {
		role  string
		limit int
	}{{"owner", 1}, {"server", 0}, {"", 1}} {
		if _, err := pool.Exec(ctx, `SELECT retire_mdm_update_latest_declarations($1,$2)`, bad.role, bad.limit); err == nil {
			t.Fatalf("retirement accepted role %q limit %d", bad.role, bad.limit)
		}
	}
	var retired int
	if err := pool.QueryRow(ctx, `SELECT retire_mdm_update_latest_declarations('server',1)`).Scan(&retired); err != nil || retired != 1 {
		t.Fatalf("first page retired %d (%v), want 1", retired, err)
	}
	if latestDeclarationExists(ctx, t, h, servers[0].String()) {
		t.Fatal("the oldest candidate was not retired first")
	}
	t.Run("candidate_scan_keeps_sealed_row", func(t *testing.T) {
		// The two unsealed candidates make the preflight proceed to the
		// delete scan. The page can hold all three remaining server rows.
		if err := pool.QueryRow(ctx, `SELECT retire_mdm_update_latest_declarations('server',10)`).Scan(&retired); err != nil || retired != 2 {
			t.Fatalf("second page retired %d (%v), want 2", retired, err)
		}
		requireSealedRow(t)
	})
	if !latestDeclarationExists(ctx, t, h, laptop.String()) {
		t.Fatal("a server retirement removed a laptop declaration")
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_revisions WHERE declaration_id=ANY($1)`, servers).Scan(&retired); err != nil || retired != 0 {
		t.Fatalf("retired declarations kept %d revisions (%v)", retired, err)
	}
	t.Run("preflight_scan_keeps_sealed_row_without_write_lock", func(t *testing.T) {
		requireSealedRow(t)
		// Only the sealed server row remains in scope. Zero deletions alone
		// cannot distinguish the preflight from the later candidate scan.
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if err := tx.QueryRow(ctx, `SELECT retire_mdm_update_latest_declarations('server',10)`).Scan(&retired); err != nil || retired != 0 {
			t.Fatalf("sealed-only scan retired %d (%v), want 0", retired, err)
		}
		var writeLocked bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=pg_backend_pid()
AND relation='public.mdm_declarations'::regclass AND mode='RowExclusiveLock' AND granted)`).Scan(&writeLocked); err != nil || writeLocked {
			t.Fatalf("sealed-only scan acquired a write lock = %t (%v), want false", writeLocked, err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		requireSealedRow(t)
	})
}

// BMC-0447 AC2: clearing the intent cascades the group link away. The
// delivered enforcement is then withdrawable by an Owner through a cohort
// preview and the configuration withdrawal; it stays unpublishable through any
// preview, and a declaration a link still references or delivers stays
// refused.
func TestLatestIntentClearLeavesDeliveredEnforcementWithdrawableByAnOwner(t *testing.T) {
	t.Parallel()
	s, h, owner, _, enrolment := publicationFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	pool := h.ApplicationPool()
	appender := audit.NewPostgresAppender()
	withdrawer, err := NewWithdrawer(s, appender, declarative.NewOperatorService(pool, appender, false))
	if err != nil {
		t.Fatal(err)
	}
	latestRecordFixture(ctx, t, h, enrolment)
	first, err := s.PrepareLatestPublication(ctx, owner, "server", "27.1")
	if err != nil || !first.Preview.Publishable {
		t.Fatalf("prepare = %+v (%v)", first, err)
	}
	if _, err = s.Publish(ctx, owner, first.Preview.ID, ""); err != nil {
		t.Fatal(err)
	}
	preview := func(declaration string) Preview {
		t.Helper()
		minted, err := s.Preview(ctx, owner, Request{Workloads: []Proposal{{Workload: Workload{ID: first.WorkloadID, Kind: UpdateWorkload, Roles: []string{"server"}, IncludeGroups: []string{}, ExcludeGroups: []string{}, Exceptions: map[string]bool{}}, SourceID: declaration}}})
		if err != nil {
			t.Fatal(err)
		}
		return minted
	}

	// A new target leaves the published declaration superseded but still
	// delivered by the group's workload: still the group's own, so refused.
	latestAccept(ctx, t, h, latestDeadlineB)
	moved, err := s.PrepareLatestPublication(ctx, owner, "server", "27.1")
	if err != nil || moved.DeclarationID == first.DeclarationID {
		t.Fatalf("prepare of a new target = %+v (%v)", moved, err)
	}
	for _, declaration := range []string{first.DeclarationID, moved.DeclarationID} {
		if _, err = withdrawer.PreviewWithdrawal(ctx, owner, WithdrawalRequest{DeclarationID: declaration}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("withdrawal of the group's declaration %s while linked: %v, want ErrInvalid", declaration, err)
		}
	}

	if err = inLatestTx(ctx, t, h, func(tx pgx.Tx) error { return softwareupdate.ClearLatestIntent(ctx, tx, "server") }); err != nil {
		t.Fatal(err)
	}
	var links int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM mdm_update_latest_group_links`).Scan(&links); err != nil || links != 0 {
		t.Fatalf("links after the intent clear = %d (%v)", links, err)
	}

	// D304 still holds: the orphan publishes to no device through any preview.
	orphanPreview := preview(first.DeclarationID)
	if orphanPreview.Publishable || orphanPreview.Counts.Unknown != 1 {
		t.Fatalf("preview of the orphaned declaration = %+v, want one Unknown", orphanPreview)
	}
	view, err := withdrawer.PreviewWithdrawal(ctx, owner, WithdrawalRequest{DeclarationID: first.DeclarationID})
	if err != nil || view.Targets != (WithdrawalCounts{Cohort: 1}) || view.Devices != 1 {
		t.Fatalf("withdrawal preview of the orphan = %+v (%v), want one cohort target", view, err)
	}
	request := WithdrawalRequest{DeclarationID: first.DeclarationID, PreviewID: orphanPreview.ID, SetToken: view.SetToken}
	if len(view.UpdateDeadlines) > 0 {
		fingerprint := WithdrawalDeadlineFingerprint(audit.ConfigurationKindDeclaration, first.DeclarationID, orphanPreview.ID, view.SetToken)
		for _, extension := range view.UpdateDeadlines {
			request.DeadlineAcknowledgements = append(request.DeadlineAcknowledgements, updateenforcement.Acknowledgement{Extension: extension, Reason: "Enforce-latest intent cleared for this cohort", MutationFingerprint: fingerprint})
		}
	}
	result, err := withdrawer.WithdrawAll(ctx, owner, request, "latest-orphan-withdrawal-0001")
	if err != nil || result.Withdrawn != (WithdrawalCounts{Cohort: 1}) {
		t.Fatalf("owner withdrawal of the orphan = %+v (%v)", result, err)
	}
	var present int
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM mdm_cohort_target_heads WHERE workload_id=$1 AND desired_present`, first.WorkloadID).Scan(&present); err != nil || present != 0 {
		t.Fatalf("delivered heads after the withdrawal = %d (%v)", present, err)
	}
	// A withdrawn declaration stays: the retained revisions refer to it.
	if !latestDeclarationExists(ctx, t, h, first.DeclarationID) {
		t.Fatal("the withdrawn declaration was removed")
	}
	// Operator routes stay refused for the orphan.
	_, err = declarative.NewOperatorService(pool, appender, false).Assign(ctx, owner, first.DeclarationID, enrolment.String(), "orphan-assign-key-000001")
	if !errors.Is(err, declarative.ErrCohortUpdateSourceReserved) {
		t.Fatalf("operator assign of the orphan: %v, want the reserved refusal", err)
	}
}

func inLatestTx(ctx context.Context, t *testing.T, h *testdb.Harness, fn func(pgx.Tx) error) error {
	t.Helper()
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		return err
	}
	if err = fn(tx); err != nil {
		_ = tx.Rollback(ctx)
		return err
	}
	return tx.Commit(ctx)
}
