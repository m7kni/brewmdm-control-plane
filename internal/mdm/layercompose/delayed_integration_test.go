package layercompose

import (
	"bytes"
	"context"
	"crypto/sha256"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

func layerPhysicalPrefixWait(t *testing.T, h *testdb.Harness, id uuid.UUID, call func() error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	held, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Rollback(ctx) }()
	if _, err := held.Exec(ctx, `SELECT device_channel_id FROM mdm_devices WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1) FOR UPDATE`, id); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- call() }()
	until := time.Now().Add(3 * time.Second)
	for {
		var waiting bool
		if err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND usename='brewmdm_app' AND wait_event_type='Lock' AND query LIKE '%FROM mdm_devices WHERE device_channel_id=$1 FOR UPDATE%')`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("layer branch bypassed physical prefix: %v", err)
		default:
		}
		if time.Now().After(until) {
			t.Fatal("layer branch never waited at physical prefix")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := held.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}

func layerTestScope(ctx context.Context, t *testing.T, tx pgx.Tx, id uuid.UUID) *mdm.TargetMutationScope {
	t.Helper()
	scope, err := mdm.LockTargetMutationScope(ctx, tx, mdm.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{id}})
	if err != nil {
		t.Fatal(err)
	}
	return scope
}

func TestLayerDelayedWorkRequiresCurrentContributorDigest(t *testing.T) {
	t.Parallel()
	h := layerHarness(t)
	ctx := context.Background()
	e := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e); err != nil {
		t.Fatal(err)
	}
	session := layerSession(t, h, "admin")
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	authoring := NewAuthoring(h.ApplicationPool(), validator, nil)
	if _, err := authoring.Create(ctx, session, AssignmentInput{SelectorKind: "device", EnrolmentID: e, DisplayName: "profile", ProfileRaw: q4Profile()}, "layer-fence-profile"); err != nil {
		t.Fatal(err)
	}
	delivery := profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender())
	worker := NewWorker(h.ApplicationPool(), delivery, nil)
	if err := worker.Expand(ctx); err != nil {
		t.Fatal(err)
	}
	if err := worker.EvaluateEnrolment(ctx, e); err != nil {
		t.Fatal(err)
	}
	var assignment uuid.UUID
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT profile_assignment_id FROM mdm_layer_units WHERE enrolment_id=$1`, e).Scan(&assignment); err != nil {
		t.Fatal(err)
	}
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	approved, err := delivery.LayerDelayedAuthorityTx(ctx, tx, layerTestScope(ctx, t, tx, e), e, assignment)
	if err != nil {
		t.Fatal(err)
	}
	if !approved {
		t.Fatal("current immutable layer receipt denied")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var receipt, evaluation uuid.UUID
	var keyDigest, receiptSet, unitSet []byte
	var unit string
	if err := h.MigrationPool().QueryRow(ctx, `SELECT receipt.id,receipt.layer_evaluation_id,receipt.idempotency_digest,receipt.authorised_profile_set_digest,unit.contributors_digest,unit.compile_unit FROM mdm_profile_assignments a JOIN mdm_profile_intent_receipts receipt ON receipt.id=a.authority_receipt_id JOIN mdm_layer_units unit ON unit.profile_assignment_id=a.id WHERE a.id=$1`, assignment).Scan(&receipt, &evaluation, &keyDigest, &receiptSet, &unitSet, &unit); err != nil {
		t.Fatal(err)
	}
	wanted := sha256.Sum256([]byte("brewmdm.layer-receipt.v1\x00" + evaluation.String() + "\x00" + unit))
	if !bytes.Equal(keyDigest, wanted[:]) || !bytes.Equal(receiptSet, unitSet) {
		t.Fatal("layer receipt is not bound to evaluation, compile unit and contributor digest")
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_profile_intent_receipts SET authority='operations.create',actor_user_id=$2,actor_session_id=$3,layer_evaluation_id=NULL WHERE id=$1`, receipt, session.UserID, session.ID); err != nil {
		t.Fatal(err)
	}
	tx, err = h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	approved, err = delivery.LayerDelayedAuthorityTx(ctx, tx, layerTestScope(ctx, t, tx, e), e, assignment)
	if err != nil {
		t.Fatal(err)
	}
	if approved {
		t.Fatal("layer row with operator receipt authorised delayed work")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_profile_intent_receipts SET authority='layer_composition',actor_user_id=NULL,actor_session_id=NULL,layer_evaluation_id=$2 WHERE id=$1`, receipt, evaluation); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_layer_units SET contributors_digest=decode(repeat('0',64),'hex') WHERE enrolment_id=$1`, e); err != nil {
		t.Fatal(err)
	}
	tx, err = h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	approved, err = delivery.LayerDelayedAuthorityTx(ctx, tx, layerTestScope(ctx, t, tx, e), e, assignment)
	if err != nil {
		t.Fatal(err)
	}
	if approved {
		t.Fatal("tampered unit contributor digest authorised delayed work")
	}
}
