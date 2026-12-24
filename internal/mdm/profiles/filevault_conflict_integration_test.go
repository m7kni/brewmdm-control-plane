package profiles

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/google/uuid"
)

func TestFileVaultConflictRejectsForeignAssignedAndIgnoresTombstone(t *testing.T) {
	t.Parallel()
	h := startProfileSchemaWithLedger(t)
	ctx := context.Background()
	enrolment := seedProfileDeliveryTarget(ctx, t, h)
	raw := []byte("foreign legacy escrow profile")
	digest := sha256.Sum256(raw)
	foreign := uuid.New()
	assignment := uuid.New()
	identifier := "com.example.foreign-escrow"
	_, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source) VALUES($1,$2,$3,'Legacy escrow',$4,$5,ARRAY['com.apple.security.FDERecoveryKeyEscrow'],'raw_upload')`, foreign, identifier, uuid.New(), raw, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	_, err = h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_profile_assignments(id,enrolment_id,profile_identifier,desired_profile_id,desired_present,desired_route,route_reason,route_input_digest,generation,transition_state) VALUES($1,$2,$3,$4,true,'imperative','imperative_below_product_floor',$5,1,'imperative_install_pending')`, assignment, enrolment, identifier, foreign, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	err = checkFileVaultConflictTx(ctx, tx, enrolment.String(), uuid.New(), uuid.New())
	_ = tx.Rollback(ctx)
	var competing *ErrCompetingFileVaultProfile
	if !errors.As(err, &competing) || competing.Identifier != identifier {
		t.Fatalf("foreign escrow conflict = %v", err)
	}
	_, err = h.ApplicationPool().Exec(ctx, `UPDATE mdm_profile_assignments SET desired_present=false,desired_profile_id=NULL,effective_profile_id=$2,transition_state='effective' WHERE id=$1`, assignment, foreign)
	if err != nil {
		t.Fatal(err)
	}
	tx, err = h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	err = checkFileVaultConflictTx(ctx, tx, enrolment.String(), uuid.New(), uuid.New())
	_ = tx.Rollback(ctx)
	if !errors.As(err, &competing) {
		t.Fatalf("effective legacy escrow not detected: %v", err)
	}
	_, err = h.ApplicationPool().Exec(ctx, `UPDATE mdm_profile_assignments SET effective_profile_id=NULL,transition_state='absent' WHERE id=$1`, assignment)
	if err != nil {
		t.Fatal(err)
	}
	tx, err = h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	err = checkFileVaultConflictTx(ctx, tx, enrolment.String(), uuid.New(), uuid.New())
	_ = tx.Rollback(ctx)
	if err != nil {
		t.Fatalf("tombstone blocked FileVault editor: %v", err)
	}
	owner := seedProfileOwner(ctx, t, h)
	layerID := uuid.New()
	layerDigest := sha256.Sum256([]byte("layer-idempotency"))
	tx, err = h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = tx.Exec(ctx, `INSERT INTO mdm_layer_assignments(id,authoring_kind,selector_kind,enrolment_id,display_name,current_revision,created_by_user_id,created_at) VALUES($1,'profile','device',$2,'Foreign layered escrow',1,$3,clock_timestamp())`, layerID, enrolment, owner.UserID)
	if err == nil {
		_, err = tx.Exec(ctx, `INSERT INTO mdm_layer_assignment_revisions(assignment_id,revision,state,profile_id,actor_user_id,actor_session_id,idempotency_digest,request_fingerprint,created_at) VALUES($1,1,'claim',$2,$3,$4,$5,$6,clock_timestamp())`, layerID, foreign, owner.UserID, owner.ID, layerDigest[:], make([]byte, 32))
	}
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	tx, err = h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	err = checkFileVaultConflictTx(ctx, tx, enrolment.String(), uuid.New(), uuid.New())
	_ = tx.Rollback(ctx)
	if !errors.As(err, &competing) {
		t.Fatalf("layered escrow claim not detected: %v", err)
	}
}
