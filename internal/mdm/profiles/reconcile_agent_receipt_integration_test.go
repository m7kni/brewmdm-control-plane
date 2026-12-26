package profiles

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestProfileReconcilePreservesDelegatedReceiptAgentUse(t *testing.T) {
	t.Parallel()
	harness := startProfileSchema(t)
	ctx := t.Context()
	pool := harness.ApplicationPool()
	issuer, credentialRow, use := uuid.New(), uuid.New(), uuid.New()
	// Seed only the persisted admission facts. No bearer or browser session is used.
	digest := sha256.Sum256(credentialRow[:])
	for _, step := range []struct {
		sql  string
		args []any
	}{
		{`WITH person AS (INSERT INTO users(id,state) VALUES($1,'active') RETURNING id)
 INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, []any{issuer}},
		{`INSERT INTO api_tokens(id,name,token_digest,created_by_user_id,created_at,expires_at) VALUES($1,'profile receipt fixture',$2,$3,clock_timestamp(),clock_timestamp()+interval '1 hour')`, []any{credentialRow, digest[:], issuer}},
		{`INSERT INTO api_token_scopes(token_id,scope) VALUES($1,'agent:operations')`, []any{credentialRow}},
		{`INSERT INTO api_token_audit_events(id,operation,actor_kind,actor_user_id,actor_token_id,subject_token_id,scopes,request_operation,occurred_at) VALUES($1,'use','api-token',$2,$3,$3,ARRAY['agent:operations'],'profile-upload',clock_timestamp())`, []any{use, issuer, credentialRow}},
	} {
		if _, err := pool.Exec(ctx, step.sql, step.args...); err != nil {
			t.Fatalf("seed delegated admission: %v", err)
		}
	}
	testdb.EnsureIdentity(ctx, t, pool, issuer)
	actor := auth.Session{UserID: issuer.String(), AgentGrant: &auth.AgentGrant{TokenID: credentialRow, UseID: use, Capability: authz.OperationsCreate}}

	enrolment := seedProfileDeliveryTarget(ctx, t, harness)
	if _, err := pool.Exec(ctx, `UPDATE mdm_devices SET os_version='15.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, enrolment); err != nil {
		t.Fatal(err)
	}
	capabilities := []byte(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.legacy"]}}}`)
	if _, err := pool.Exec(ctx, `UPDATE mdm_enrolments SET supervised=true,ddm_client_capabilities=$2 WHERE id=$1`, enrolment, capabilities); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES($1,'test')`, enrolment); err != nil {
		t.Fatal(err)
	}
	seedProfileCapabilityReport(ctx, t, harness, enrolment)
	store := NewPostgresStore(pool, audit.NewPostgresAppender(), RoutingConfig{DeclarativeEnabled: true, ProfileHostReady: true, ProfileOrigin: "https://profiles.example.test"})
	service, err := NewService(store, fixtureValidator(t))
	if err != nil {
		t.Fatal(err)
	}
	raw := []byte(validProfileXML())
	delivery, err := service.Upload(ctx, actor, enrolment.String(), raw, "delegated-receipt-reselection")
	if err != nil {
		t.Fatalf("admit delegated assignment: %v", err)
	}

	type currentReceipt struct {
		id, profileID uuid.UUID
		generation    int64
	}
	readCurrent := func(wantRoute Route) currentReceipt {
		t.Helper()
		var current currentReceipt
		var route string
		var exactAttribution bool
		var storedRaw []byte
		if err := pool.QueryRow(ctx, `SELECT receipt.id,profile.id,assignment.generation,assignment.desired_route,profile.raw_profile,
COALESCE(receipt.agent_use_id=$2 AND receipt.actor_user_id=$3 AND receipt.authority='operations.create' AND receipt.actor_session_id IS NULL AND receipt.layer_evaluation_id IS NULL,false)
FROM mdm_profile_assignments assignment
JOIN mdm_profile_intent_receipts receipt ON receipt.id=assignment.authority_receipt_id AND receipt.assignment_id=assignment.id AND receipt.generation=assignment.generation AND receipt.desired_present AND receipt.desired_profile_id=assignment.desired_profile_id
JOIN mdm_profiles profile ON profile.id=assignment.desired_profile_id
WHERE assignment.id=$1 AND assignment.desired_present`, delivery.AssignmentID, use, issuer).Scan(&current.id, &current.profileID, &current.generation, &route, &storedRaw, &exactAttribution); err != nil {
			t.Fatalf("read current assignment and receipt: %v", err)
		}
		if route != string(wantRoute) {
			t.Fatalf("desired route = %s, want %s", route, wantRoute)
		}
		if !exactAttribution {
			t.Fatal("current receipt does not retain the original delegated use and issuer without browser or layer attribution")
		}
		if !bytes.Equal(storedRaw, raw) {
			t.Fatal("current receipt does not bind the original profile bytes")
		}
		return current
	}
	before := readCurrent(RouteDeclarative)
	if _, err := pool.Exec(ctx, `UPDATE mdm_enrolments SET ddm_client_capabilities='{}'::jsonb WHERE id=$1`, enrolment); err != nil {
		t.Fatal(err)
	}
	seedProfileCapabilityReport(ctx, t, harness, enrolment)
	if err := store.Reconcile(ctx); err != nil {
		var dbErr *pgconn.PgError
		if errors.As(err, &dbErr) {
			t.Fatalf("reselect delegated profile route: SQLSTATE %s (%s)", dbErr.Code, dbErr.ConstraintName)
		}
		t.Fatalf("reselect delegated profile route: %v", err)
	}
	after := readCurrent(RouteImperative)
	if after.generation != before.generation+1 || after.id == before.id || after.profileID != before.profileID {
		t.Fatal("route reselection must bind a fresh receipt and generation to the same profile")
	}
}
