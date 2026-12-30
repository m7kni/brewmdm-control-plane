package policyack

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestAcceptRejectsUndeliveredRevisionAndCommitsAudit(t *testing.T) {
	h := testdb.Start(t)
	ctx := context.Background()
	policyAckSchema(ctx, t, h)
	token, device := policyAckSeed(ctx, t, h, true)
	s := NewService(h.ApplicationPool())
	if _, err := s.Accept(ctx, endpoint.SessionTokenDigest(token), policyAckRaw(uuid.NewString(), 2, "failed")); !errors.Is(err, ErrUndelivered) {
		t.Fatalf("undelivered error=%v", err)
	}
	var audits, acknowledgements int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM policy_application_acknowledgement_audits),(SELECT count(*) FROM policy_application_acknowledgements)`).Scan(&audits, &acknowledgements); err != nil {
		t.Fatal(err)
	}
	if audits != 1 || acknowledgements != 0 {
		t.Fatalf("audit=%d acknowledgements=%d", audits, acknowledgements)
	}
	_ = device
}

func TestAcceptProjectsUnknownSeparatelyFromFailedAndReplays(t *testing.T) {
	h := testdb.Start(t)
	ctx := context.Background()
	policyAckSchema(ctx, t, h)
	token, device := policyAckSeed(ctx, t, h, true)
	_, other := policyAckSeed(ctx, t, h, true)
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO policy_delivery_records(endpoint_id,effective_revision,baseline_revision,delivered_at) VALUES($1,1,1,clock_timestamp()),($2,1,1,clock_timestamp())`, device, other); err != nil {
		t.Fatal(err)
	}
	s := NewService(h.ApplicationPool())
	id := uuid.NewString()
	committed, err := s.Accept(ctx, endpoint.SessionTokenDigest(token), policyAckRaw(id, 1, "failed"))
	if err != nil || committed.Status != "committed" {
		t.Fatalf("commit=%#v %v", committed, err)
	}
	replayed, err := s.Accept(ctx, endpoint.SessionTokenDigest(token), policyAckRaw(id, 1, "failed"))
	if err != nil || replayed.Status != "replayed" || !replayed.ReceivedAt.Equal(committed.ReceivedAt) {
		t.Fatalf("replay=%#v %v", replayed, err)
	}
	var failed, unknown string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT application_state FROM policy_application_state_projection WHERE endpoint_id=$1 AND effective_revision=1`, device).Scan(&failed); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT application_state FROM policy_application_state_projection WHERE endpoint_id=$1 AND effective_revision=1`, other).Scan(&unknown); err != nil {
		t.Fatal(err)
	}
	if failed != "failed" || unknown != "unknown" {
		t.Fatalf("failed=%q unknown=%q", failed, unknown)
	}
}

func TestAcceptAuditsConflictingReuseWhenTimestampSpellingChanges(t *testing.T) {
	h := testdb.Start(t)
	ctx := context.Background()
	policyAckSchema(ctx, t, h)
	token, device := policyAckSeed(ctx, t, h, true)
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO policy_delivery_records(endpoint_id,effective_revision,baseline_revision,delivered_at) VALUES($1,1,1,clock_timestamp())`, device); err != nil {
		t.Fatal(err)
	}
	service := NewService(h.ApplicationPool())
	id := uuid.NewString()
	original := policyAckRaw(id, 1, "applied")
	if _, err := service.Accept(ctx, endpoint.SessionTokenDigest(token), original); err != nil {
		t.Fatal(err)
	}
	changed := []byte(strings.Replace(string(original), "2026-08-12T10:15:30Z", "2026-08-12T11:15:30+01:00", 1))
	if _, err := service.Accept(ctx, endpoint.SessionTokenDigest(token), changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed timestamp spelling error=%v", err)
	}
	var audits, acknowledgements int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM policy_application_acknowledgement_audits WHERE disposition='conflicting-idempotency-reuse'),(SELECT count(*) FROM policy_application_acknowledgements)`).Scan(&audits, &acknowledgements); err != nil {
		t.Fatal(err)
	}
	if audits != 1 || acknowledgements != 1 {
		t.Fatalf("audits=%d acknowledgements=%d", audits, acknowledgements)
	}
}

func TestAcceptStoresAcknowledgementsForDistinctDeliveredRevisions(t *testing.T) {
	h := testdb.Start(t)
	ctx := context.Background()
	policyAckSchema(ctx, t, h)
	token, device := policyAckSeed(ctx, t, h, true)
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO policy_delivery_records(endpoint_id,effective_revision,baseline_revision,delivered_at) VALUES($1,1,1,clock_timestamp()),($1,2,2,clock_timestamp())`, device); err != nil {
		t.Fatal(err)
	}
	service := NewService(h.ApplicationPool())
	for _, revision := range []int{1, 2} {
		result, err := service.Accept(ctx, endpoint.SessionTokenDigest(token), policyAckRaw(uuid.NewString(), revision, "applied"))
		if err != nil || result.Status != "committed" {
			t.Fatalf("revision %d result=%#v error=%v", revision, result, err)
		}
	}
	var acknowledgements int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM policy_application_acknowledgements WHERE endpoint_id=$1 AND effective_revision IN (1,2)`, device).Scan(&acknowledgements); err != nil {
		t.Fatal(err)
	}
	if acknowledgements != 2 {
		t.Fatalf("acknowledgements=%d, want 2", acknowledgements)
	}
}

func TestDeliveryLedgerMigrationBackfillsExistingBrewfileDelivery(t *testing.T) {
	h := testdb.Start(t)
	ctx := context.Background()
	policyAckSchemaBeforeDeliveryLedger(ctx, t, h)
	_, device := policyAckSeed(ctx, t, h, true)
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision) VALUES($1,1,1)`, device); err != nil {
		t.Fatal(err)
	}
	deliveredAt := time.Date(2026, 8, 13, 12, 0, 0, 0, time.UTC)
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO brewfile_execution_history(endpoint_id,effective_revision,event,recorded_at) VALUES($1,1,'policy-delivered',$2)`, device, deliveredAt); err != nil {
		t.Fatal(err)
	}
	applyPolicyAckSchemaFragment(ctx, t, h, "000000000135_policy_delivery_record.sql")
	var baseline int64
	var recorded time.Time
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT baseline_revision,delivered_at FROM policy_delivery_records WHERE endpoint_id=$1 AND effective_revision=1`, device).Scan(&baseline, &recorded); err != nil {
		t.Fatal(err)
	}
	if baseline != 1 || !recorded.Equal(deliveredAt) {
		t.Fatalf("backfilled baseline=%d delivered_at=%s, want 1 and %s", baseline, recorded, deliveredAt)
	}
}

func policyAckSchema(ctx context.Context, t *testing.T, h *testdb.Harness) {
	t.Helper()
	policyAckSchemaBeforeReplays(ctx, t, h)
	applyPolicyAckSchemaFragment(ctx, t, h, "000000001799_policy_application_replays.sql")
}

func policyAckSchemaBeforeReplays(ctx context.Context, t *testing.T, h *testdb.Harness) {
	t.Helper()
	policyAckSchemaBeforeDeliveryLedger(ctx, t, h)
	applyPolicyAckSchemaFragment(ctx, t, h, "000000000135_policy_delivery_record.sql")
	applyPolicyAckSchemaFragment(ctx, t, h, "000000001628_mdm_setup_agent_evidence.sql")
	applyPolicyAckSchemaFragment(ctx, t, h, "000000001673_policy_setup_deliveries.sql")
	// Mirror the maintenance contract in this reduced fixture; the HTTP
	// lifecycle proof uses the complete schema instead.
	if _, err := h.MigrationPool().Exec(ctx, `GRANT DELETE ON policy_application_acknowledgements, policy_application_acknowledgement_audits TO brewmdm_app`); err != nil {
		t.Fatal(err)
	}
}

func policyAckSchemaBeforeDeliveryLedger(ctx context.Context, t *testing.T, h *testdb.Harness) {
	t.Helper()
	if _, err := h.AdminPool().Exec(ctx, `CREATE EXTENSION IF NOT EXISTS pgcrypto`); err != nil {
		t.Fatal(err)
	}
	applyPolicyAckSchemaFragment(ctx, t, h, "000000000040_endpoint_device.sql")
	for _, sql := range []string{`CREATE TABLE policy_baselines(revision bigint PRIMARY KEY)`, `CREATE TABLE policy_effective_bundles(device_id uuid NOT NULL,effective_revision bigint NOT NULL,baseline_revision bigint NOT NULL)`, `CREATE TABLE brewfile_execution_history(endpoint_id uuid NOT NULL,effective_revision bigint,event text NOT NULL,recorded_at timestamptz NOT NULL DEFAULT clock_timestamp())`, `GRANT SELECT,INSERT,UPDATE ON policy_baselines,policy_effective_bundles,brewfile_execution_history TO brewmdm_app`} {
		if _, err := h.MigrationPool().Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO policy_baselines(revision) VALUES(1),(2)`); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"000000000128_policy_application_acknowledgements.sql", "000000000129_policy_application_state_projection.sql"} {
		applyPolicyAckSchemaFragment(ctx, t, h, name)
	}
}

func applyPolicyAckSchemaFragment(ctx context.Context, t *testing.T, h *testdb.Harness, name string) {
	t.Helper()
	raw, err := policyAckSchemaFragment(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, string(raw)); err != nil {
		t.Fatalf("apply %s: %v", name, err)
	}
}

func policyAckSchemaFragment(name string) ([]byte, error) {
	switch name {
	case "000000000040_endpoint_device.sql":
		return os.ReadFile("../../db/schema/000000000040_endpoint_device.sql")
	case "000000000128_policy_application_acknowledgements.sql":
		return os.ReadFile("../../db/schema/000000000128_policy_application_acknowledgements.sql")
	case "000000000129_policy_application_state_projection.sql":
		return os.ReadFile("../../db/schema/000000000129_policy_application_state_projection.sql")
	case "000000000135_policy_delivery_record.sql":
		return os.ReadFile("../../db/schema/000000000135_policy_delivery_record.sql")
	case "000000001628_mdm_setup_agent_evidence.sql":
		return os.ReadFile("../../db/schema/000000001628_mdm_setup_agent_evidence.sql")
	case "000000001673_policy_setup_deliveries.sql":
		return os.ReadFile("../../db/schema/000000001673_policy_setup_deliveries.sql")
	case "000000001799_policy_application_replays.sql":
		return os.ReadFile("../../db/schema/000000001799_policy_application_replays.sql")
	default:
		return nil, os.ErrNotExist
	}
}

func policyAckSeed(ctx context.Context, t *testing.T, h *testdb.Harness, active bool) ([]byte, uuid.UUID) {
	t.Helper()
	device, key, challenge := uuid.New(), uuid.New(), uuid.New()
	token := sha256.Sum256([]byte(uuid.NewString()))
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at) VALUES($1,'Ack test endpoint','test',$2,clock_timestamp())`, device, map[bool]string{true: "active", false: "revoked"}[active]); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($1,$2,1,'key','active',clock_timestamp())`, key, device); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at)
 VALUES($1,$2,$3,'challenge','body','device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour')`, challenge, device, key); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
 VALUES($1,$2,$3,$4,$5,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '2 hours')`, uuid.New(), device, key, challenge, token[:]); err != nil {
		t.Fatal(err)
	}
	return token[:], device
}
func policyAckRaw(id string, revision int, outcome string) []byte {
	reason := ``
	if outcome != "applied" {
		reason = `,"reason":"test failure"`
	}
	return []byte(`{"schemaId":"urn:brewmdm:protocol:policy-application-acknowledgement:v1","protocolVersion":1,"acknowledgementId":"` + id + `","effectiveRevision":` + strconv.Itoa(revision) + `,"outcome":"` + outcome + `"` + reason + `,"occurredAt":"2026-08-12T10:15:30Z"}`)
}
