package layercompose

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// TestGroupRevisionWriterAndMDMCompositionDoNotDeadlock races a dynamic
// group revision writer against the composer for an enrolment that no longer
// has a correlated agent, but is still a member by enrolment ID.
//
// The writer locks device_groups and then takes a foreign-key share lock on
// mdm_enrolments when it copies the MDM member into the new revision. The
// composer locks the enrolment before taking a share lock on the group row.
// The choreography pins the interleaving with a third transaction holding the
// writer's actor row, and waits on pg_stat_activity, never on wall-clock sleeps.
func TestGroupRevisionWriterAndMDMCompositionDoNotDeadlock(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	e := layerEnrolment(t, h)
	admin := layerSession(t, h, "admin")
	operator := layerSession(t, h, "operator")
	reviser := layerSession(t, h, "admin")
	agent := uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'agent','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, agent, admin.UserID); err != nil {
		t.Fatal(err)
	}
	var channel string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, e).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	proof := sha256.Sum256([]byte("lock order correlation"))
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, agent, proof[:]); err != nil {
		t.Fatal(err)
	}

	// A dynamic group whose first revision holds the Mac's agent endpoint.
	service := groups.NewService(h.ApplicationPool(), groups.Limits{PageItems: 2, CursorUTF8Bytes: 1024, ResponseBytes: 4096, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 8})
	rule := groups.Rule{Predicate: &groups.Predicate{Fact: "ddm.passcode.is-compliant", Op: "equals", Value: "true"}}
	adminID := uuid.MustParse(admin.UserID)
	var group uuid.UUID
	if err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		group, _, err = service.CreateTx(ctx, tx, groups.DefinitionTx{ActorUserID: adminID, Name: "Lock order group"}, &rule)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO device_group_membership_spans(group_id,added_revision,endpoint_id) VALUES($1,1,$2)`, group, agent)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	a := NewAuthoring(h.ApplicationPool(), nil, nil)
	if _, err := a.SetGroupPriority(ctx, operator, group, 10, "lock-order-priority-"+group.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Create(ctx, operator, AssignmentInput{SelectorKind: "group", GroupID: group, DisplayName: "group policy", AbsentKeys: []string{"opaque/profile/com.example.lock-order"}}, "lock-order-claim-"+group.String()); err != nil {
		t.Fatal(err)
	}
	worker := NewWorker(h.ApplicationPool(), nil, nil)
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	var targeting string
	var accepted int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT targeting,accepted_generation FROM mdm_layer_device_state WHERE enrolment_id=$1`, e).Scan(&targeting, &accepted); err != nil {
		t.Fatal(err)
	}
	if targeting != "live" || accepted != 1 {
		t.Fatalf("live group composition not accepted: targeting=%s generation=%d", targeting, accepted)
	}

	// The agent correlation is lost, but the next group revision lists the
	// MDM enrolment. This is current evidence, not a reason to carry the claim.
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_agent_device_correlations SET status='uncorrelated',confidence='none',agent_device_id=NULL WHERE device_channel_id=$1`, channel); err != nil {
		t.Fatal(err)
	}
	if err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		digest := groups.MembershipDigest(nil, []uuid.UUID{e})
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at,previous_revision) VALUES($1,2,'Lock order group',$2,$3,clock_timestamp(),1)`, group, digest, adminID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `SELECT end_device_group_memberships($1,2,NULL,NULL)`, group); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,2,$2)`, group, e); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `UPDATE device_groups SET current_revision=2 WHERE id=$1`, group)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}

	// Barrier: hold the reviser's user row so the writer stops after its
	// group lock, at the first revision insert's foreign-key check.
	blocker, err := h.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(context.Background()) }()
	if _, err := blocker.Exec(ctx, `SELECT id FROM users WHERE id=$1 FOR UPDATE`, reviser.UserID); err != nil {
		t.Fatal(err)
	}

	writerTx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = writerTx.Rollback(context.Background()) }()
	writerDone := make(chan error, 1)
	go func() {
		_, err := service.ReviseTx(ctx, writerTx, group, groups.DefinitionTx{ActorUserID: uuid.MustParse(reviser.UserID), Name: "Lock order group renamed"})
		writerDone <- err
	}()
	writerPID := writerTx.Conn().PgConn().PID()
	awaitBlockedBy(ctx, t, h, writerPID, blocker.Conn().PgConn().PID(), writerDone, "group revision writer")

	composerDone := make(chan error, 1)
	composerPID := make(chan uint32, 1)
	go func() {
		composerDone <- store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
			composerPID <- tx.Conn().PgConn().PID()
			return worker.evaluateTx(ctx, tx, e, &compositionMetrics{})
		})
	}()
	var composer uint32
	select {
	case composer = <-composerPID:
	case err := <-composerDone:
		t.Fatalf("layer composer transaction did not start: %v", err)
	case <-ctx.Done():
		t.Fatal("layer composer transaction did not start")
	}
	// The composer now holds the enrolment row and waits for the group row.
	awaitBlockedBy(ctx, t, h, composer, writerPID, composerDone, "layer composer")

	if err := blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	writerErr := receive(ctx, t, writerDone, "group revision writer")
	if writerErr == nil {
		if err := writerTx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	} else {
		_ = writerTx.Rollback(ctx)
	}
	composerErr := receive(ctx, t, composerDone, "layer composer")
	var pgErr *pgconn.PgError
	if errors.As(composerErr, &pgErr) && pgErr.Code == "40P01" {
		t.Fatalf("layer composer aborted by deadlock against the group revision writer: %v (writer err=%v)", composerErr, writerErr)
	}
	if writerErr != nil || !errors.Is(composerErr, ErrStaleLayerClaims) {
		t.Fatalf("expected group revision to commit and stale composition to retry: writer=%v composer=%v", writerErr, composerErr)
	}
	var members int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_group_enrolment_memberships WHERE group_id=$1 AND revision=3 AND enrolment_id=$2`, group, e).Scan(&members); err != nil || members != 1 {
		t.Fatalf("revision 3 lost the MDM member: count=%d err=%v", members, err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	var selectedRevision int64
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT entry.targeting,entry.selector_revision FROM mdm_layer_device_state head
JOIN mdm_layer_generation_entries entry ON entry.enrolment_id=head.enrolment_id AND entry.generation=head.accepted_generation
WHERE head.enrolment_id=$1`, e).Scan(&targeting, &selectedRevision); err != nil || targeting != "live" || selectedRevision != 3 {
		t.Fatalf("composition did not select the new live group revision: targeting=%s revision=%d err=%v", targeting, selectedRevision, err)
	}
}

// awaitBlockedBy returns once backend waiter is blocked on a heavyweight lock
// held by backend holder. A transaction that finishes first fails the test
// with its own error. It polls pg_blocking_pids until the context
// deadline, failing the test on expiry.
func awaitBlockedBy(ctx context.Context, t *testing.T, h *testdb.Harness, waiter, holder uint32, done <-chan error, name string) {
	t.Helper()
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked bool
		if err := h.AdminPool().QueryRow(ctx, `SELECT $2::int = ANY(pg_blocking_pids($1::int))`, int64(waiter), int64(holder)).Scan(&blocked); err != nil {
			t.Fatalf("observe lock wait of backend %d: %v", waiter, err)
		}
		if blocked {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("backend %d was not blocked by backend %d before the deadline", waiter, holder)
		case err := <-done:
			t.Fatalf("%s finished before it blocked on backend %d: err=%v", name, holder, err)
		case <-ticker.C:
		}
	}
}

func receive(ctx context.Context, t *testing.T, done <-chan error, name string) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		t.Fatalf("%s did not finish before the deadline", name)
		return nil
	}
}
