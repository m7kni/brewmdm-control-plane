package groups

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/codeownership"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Catches direct and indirect browser writes that bypass applied ownership,
// including idempotent receipt replay after a resource was adopted by code.
func TestCodeOwnershipGuardsGroupMutations(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := startGroupSchema(t)
	owner := seedGroupSession(ctx, t, h, "owner")
	service := newGroupService(h)
	input := CreateInput{UserID: owner.UserID, SessionID: owner.ID, Name: "Managed", EndpointIDs: []string{}, IdempotencyDigest: testDigest("owned-create"), RequestFingerprint: testDigest("owned-create-request")}
	created, err := service.Create(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	rule := Rule{Predicate: &Predicate{Fact: "platform", Op: "equals", Value: "macos"}}
	if err = service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: rule}); err != nil {
		t.Fatal(err)
	}
	receipt := seedOwnershipReceipt(t, h, owner.UserID, "0123456789abcdef0123456789abcdef01234567")
	adopt := func() {
		tx, e := h.ApplicationPool().Begin(ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if e = codeownership.RecordApplyTx(ctx, tx, receipt, []codeownership.Adoption{{Key: "engineering", Class: "group", ID: uuid.MustParse(created.Group.ID), Desired: []byte(`{"apiVersion":"config.brewmdm.io/v2","kind":"DynamicGroup","key":"engineering","desiredState":"present","spec":{"name":"Managed","rule":{"predicate":{"fact":"platform","op":"equals","value":"macos"}}}}`)}}); e != nil {
			t.Fatal(e)
		}
		if e = tx.Commit(ctx); e != nil {
			t.Fatal(e)
		}
	}
	adopt()
	read, err := service.Read(ctx, owner.UserID, owner.ID, created.Group.ID)
	if err != nil || read.Group.Ownership == nil || read.Group.Ownership.Drift != "in-sync" || read.Group.Ownership.ReceiptID != receipt.String() {
		t.Fatalf("applied read metadata %+v %v", read.Group.Ownership, err)
	}
	expect := func(err error) {
		t.Helper()
		var conflict *codeownership.Conflict
		if !errors.As(err, &conflict) {
			t.Fatalf("managed write: got %v, want code-owned", err)
		}
		w := httptest.NewRecorder()
		if !codeownership.WriteConflict(w, err) || w.Code != 409 {
			t.Fatal("conflict adapter")
		}
		var body map[string]string
		if json.Unmarshal(w.Body.Bytes(), &body) != nil || len(body) != 3 || body["error"] != "code-owned" || body["resourceKey"] != "engineering" || body["sourceRevision"] != "0123456789abcdef0123456789abcdef01234567" {
			t.Fatalf("unstable contract: %s", w.Body.String())
		}
	}
	_, err = service.Create(ctx, input)
	expect(err)
	_, err = service.Revise(ctx, ReviseInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Name: "Changed", EndpointIDs: []string{}, IdempotencyDigest: testDigest("owned-revise"), RequestFingerprint: testDigest("owned-revise-request")})
	expect(err)
	expect(service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: rule}))
	_, _, err = service.Evaluate(ctx, EvaluateInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, TriggerKind: "on-demand"})
	expect(err)
	if scheduled, err := service.EvaluateScheduled(ctx); err != nil || len(scheduled) != 1 {
		t.Fatalf("code-owned rule lost scheduled membership publication: %+v %v", scheduled, err)
	}
	// The same section still admits unmanaged edits.
	input.Name = "Unmanaged"
	input.IdempotencyDigest = testDigest("unmanaged")
	input.RequestFingerprint = testDigest("unmanaged-request")
	unmanaged, err := service.Create(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.Revise(ctx, ReviseInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: unmanaged.Group.ID, Name: "Editable", EndpointIDs: []string{}, IdempotencyDigest: testDigest("unmanaged-revise"), RequestFingerprint: testDigest("unmanaged-revise-request")}); err != nil {
		t.Fatal(err)
	}
	suspender := codeownership.NewService(h.ApplicationPool())
	suspension := codeownership.SuspendInput{UserID: owner.UserID, SessionID: owner.ID, Class: "group", ResourceID: created.Group.ID, Reason: "Emergency correction"}
	if _, err = h.ApplicationPool().Exec(ctx, `UPDATE sessions SET oidc_identity_id=NULL WHERE id=$1`, owner.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = suspender.Suspend(ctx, suspension); !errors.Is(err, codeownership.ErrForbidden) {
		t.Fatalf("session with no provider identity accepted: %v", err)
	}
	testdb.SignIn(ctx, t, h.ApplicationPool(), owner.ID)

	// Suspension is routine (#1550): the sign-in proof may be a day old, but
	// the session itself must be live.
	if _, err = h.ApplicationPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day', idle_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, owner.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = suspender.Suspend(ctx, suspension); !errors.Is(err, codeownership.ErrForbidden) {
		t.Fatalf("idled-out session accepted: %v", err)
	}
	if _, err = h.ApplicationPool().Exec(ctx, `UPDATE sessions SET idle_expires_at=clock_timestamp()+interval '1 hour' WHERE id=$1`, owner.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = h.MigrationPool().Exec(ctx, `REVOKE INSERT ON fleet_config_ownership_suspensions FROM brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	if _, err = suspender.Suspend(ctx, suspension); !errors.Is(err, codeownership.ErrUnavailable) {
		t.Fatalf("audit failure accepted: %v", err)
	}
	read, err = service.Read(ctx, owner.UserID, owner.ID, created.Group.ID)
	if err != nil || read.Group.Ownership.State != "code-owned" {
		t.Fatalf("audit failure released ownership: %+v %v", read.Group.Ownership, err)
	}
	if _, err = h.MigrationPool().Exec(ctx, `GRANT INSERT ON fleet_config_ownership_suspensions TO brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	suspension.Reason = " "
	if _, err = suspender.Suspend(ctx, suspension); !errors.Is(err, codeownership.ErrInvalid) {
		t.Fatalf("blank reason accepted: %v", err)
	}
	suspension.Reason = "Emergency correction"
	metadata, err := suspender.Suspend(ctx, suspension)
	if err != nil || metadata.State != "suspended" || metadata.Drift != "unknown" {
		t.Fatalf("suspend %+v %v", metadata, err)
	}
	var audits int
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM fleet_config_ownership_suspensions WHERE actor_user_id=$1 AND session_id=$2 AND receipt_id=$3 AND reason=$4`, owner.UserID, owner.ID, receipt, suspension.Reason).Scan(&audits); err != nil || audits != 1 {
		t.Fatalf("audit=%d err=%v", audits, err)
	}
	if _, err = service.Revise(ctx, ReviseInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Name: "Emergency correction", EndpointIDs: []string{}, IdempotencyDigest: testDigest("suspended-revise"), RequestFingerprint: testDigest("suspended-revise-request")}); err != nil {
		t.Fatal(err)
	}
	read, err = service.Read(ctx, owner.UserID, owner.ID, created.Group.ID)
	if err != nil || read.Group.Ownership.State != "suspended" || read.Group.Ownership.Drift != "different" {
		t.Fatalf("emergency edit drift hidden: %+v %v", read.Group.Ownership, err)
	}
	adopt()
	expect(service.SetRule(ctx, SetRuleInput{UserID: owner.UserID, SessionID: owner.ID, GroupID: created.Group.ID, Rule: rule}))
	if _, err = h.ApplicationPool().Exec(ctx, `UPDATE fleet_config_ownership_suspensions SET reason='rewritten'`); err == nil {
		t.Fatal("application role rewrote immutable suspension audit")
	}
	// Expired-session retention must remain possible without erasing the exact
	// session UUID that authorized the historical suspension.
	if _, err = h.MigrationPool().Exec(ctx, `DELETE FROM sessions WHERE id=$1`, owner.ID); err != nil {
		t.Fatalf("suspension audit blocked session retention: %v", err)
	}
	var retainedSession string
	if err = h.ApplicationPool().QueryRow(ctx, `SELECT session_id::text FROM fleet_config_ownership_suspensions WHERE receipt_id=$1`, receipt).Scan(&retainedSession); err != nil || retainedSession != owner.ID {
		t.Fatalf("lost suspension provenance %s %v", retainedSession, err)
	}

}

func seedOwnershipReceipt(t *testing.T, h *testdb.Harness, user, source string) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	token, receipt := uuid.New(), uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES($1,'ownership fixture',$2,$3,now(),now()+interval '1 hour')`, token, testDigest(token.String()), user); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO fleet_config_apply_receipts(id,idempotency_digest,request_digest,token_id,token_scope,minted_by_user_id,instance_id,source_revision,plan_digest,bundle_digest,observed_state_digest,applied_at,receipt) SELECT $1,$2,$2,$3,'fleet-config:apply',$4,instance_id,$5,$2,$2,$2,now(),'{}'::bytea FROM brewmdm_instance_identity WHERE singleton`, receipt, testDigest(receipt.String()), token, user, source); err != nil {
		t.Fatal(err)
	}
	return receipt
}
