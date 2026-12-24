package managedscript

import (
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
)

type readinessFixture struct {
	scriptFixture
	token   endpoint.SessionTokenDigest
	inspect ReadinessInput
}

func newReadinessFixture(t *testing.T) readinessFixture {
	t.Helper()
	f := startScriptFixture(t)
	device, token := seedScriptDevice(t.Context(), t, f.harness, f.owner, "Readiness Mac", "macos")
	in := ReadinessInput{DeviceID: device, InstanceID: f.instanceID, AgentOrigin: "https://agent.example.test", BindingGeneration: uuid.New(), Operation: "inspect"}
	if _, err := f.harness.MigrationPool().Exec(t.Context(), `UPDATE brewmdm_instance_identity SET agent_origin=$1 WHERE singleton`, in.AgentOrigin); err != nil {
		t.Fatal(err)
	}
	pool := f.harness.ApplicationPool()
	if _, err := pool.Exec(t.Context(), `INSERT INTO device_enrollment_claims
  (id,reserved_device_id,reserved_key_id,secret_digest,locator_digest,public_key,key_fingerprint,proposed_name,
   endpoint_update_variant,device_identity_custody,status,created_at,expires_at)
  SELECT gen_random_uuid(),device_id,id,sha256(uuid_send(id)),sha256(uuid_send(device_id)),public_key,sha256(public_key),
   'Readiness Mac','test','system-keychain-root-helper/v1','approved',clock_timestamp(),clock_timestamp()+interval '1 hour'
  FROM device_keys WHERE device_id=$1`, device); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(t.Context(), `INSERT INTO managed_script_readiness(device_id,instance_id) VALUES($1,$2)`, device, f.instanceID); err != nil {
		t.Fatal(err)
	}
	return readinessFixture{f, token, in}
}

func (f readinessFixture) check(t *testing.T, in ReadinessInput, want ReadinessResult) uuid.UUID {
	t.Helper()
	got, err := f.ingress.ReconcileScriptReadiness(t.Context(), f.token, in)
	if err != nil {
		t.Fatal(err)
	}
	if in.Operation == "inspect" && (want.State == "pending" || want.State == "eligible") {
		if got.InspectionID == uuid.Nil {
			t.Fatal("missing inspection")
		}
		want.InspectionID = got.InspectionID
	}
	if got != want {
		t.Fatalf("unexpected disposition: state=%s reason=%s", got.State, got.Reason)
	}
	return got.InspectionID
}

func (f readinessFixture) reject(t *testing.T, token endpoint.SessionTokenDigest, in ReadinessInput, want error) {
	t.Helper()
	snapshot := func() string {
		var row string
		if err := f.harness.ApplicationPool().QueryRow(t.Context(), `SELECT to_jsonb(r)::text FROM managed_script_readiness r WHERE device_id=$1`, f.inspect.DeviceID).Scan(&row); err != nil {
			t.Fatal(err)
		}
		return row
	}
	before := snapshot()
	got, err := f.ingress.ReconcileScriptReadiness(t.Context(), token, in)
	if !errors.Is(err, want) || got != (ReadinessResult{}) || snapshot() != before {
		t.Fatalf("wanted unchanged refusal (%v), got %v", want, err)
	}
}

func TestScriptReadinessTransactionPublicationAndLostReply(t *testing.T) {
	t.Parallel()
	f := newReadinessFixture(t)
	pending := ReadinessResult{State: "pending"}
	ack := f.inspect
	ack.Operation = "acknowledge"
	ack.PublicationID = uuid.New()
	ack.InspectionID = f.check(t, f.inspect, pending)
	hold := f.inspect
	hold.Operation, hold.Reason = "refuse", "storage-unavailable"
	pending.Reason = hold.Reason
	f.check(t, hold, pending)
	f.reject(t, f.token, ack, ErrConflict)
	ack.InspectionID = f.check(t, f.inspect, pending)
	eligible := ReadinessResult{State: "eligible", PublicationID: ack.PublicationID}
	f.check(t, ack, eligible)
	f.reject(t, f.token, ack, ErrConflict)
	// After losing the reply, a new inspection must recover the committed publication.
	ack.InspectionID = f.check(t, f.inspect, eligible)
	held := eligible
	held.Reason = hold.Reason
	f.check(t, hold, held)
	f.reject(t, f.token, ack, ErrConflict)
	ack.InspectionID = f.check(t, f.inspect, held)
	f.check(t, ack, eligible)
	ack.PublicationID = uuid.New()
	f.reject(t, f.token, ack, ErrConflict)
	ack.InspectionID = f.check(t, f.inspect, eligible)
	terminal := ReadinessResult{State: "refused", Reason: "history-invalid"}
	f.check(t, ack, terminal)
	f.reject(t, f.token, ack, ErrConflict)
	f.check(t, hold, terminal)
	f.check(t, f.inspect, terminal)
	var retained bool
	if err := f.harness.ApplicationPool().QueryRow(t.Context(), `SELECT publication_id=$2 AND first_acknowledged_at IS NOT NULL
  AND refused_at IS NOT NULL AND inspection_digest IS NULL FROM managed_script_readiness WHERE device_id=$1`, ack.DeviceID, eligible.PublicationID).Scan(&retained); err != nil || !retained {
		t.Fatalf("publication not retained: %v", err)
	}
}

func TestScriptReadinessTransactionAuthority(t *testing.T) {
	t.Parallel()
	f := newReadinessFixture(t)
	ctx := t.Context()
	legacy, legacyToken := seedScriptDevice(ctx, t, f.harness, f.owner, "Legacy Mac", "macos")
	linux, linuxToken := seedScriptDevice(ctx, t, f.harness, f.owner, "Linux fixture", "linux")
	other := f.inspect
	other.DeviceID = linux
	f.reject(t, linuxToken, other, ErrUnauthorized)
	other.DeviceID = legacy
	f.reject(t, f.token, other, ErrUnauthorized)
	got, err := f.ingress.ReconcileScriptReadiness(ctx, legacyToken, other)
	if err != nil || got != (ReadinessResult{State: "unknown"}) {
		t.Fatalf("legacy metadata was not unknown: %v", err)
	}
	other.Operation, other.InspectionID, other.PublicationID = "acknowledge", uuid.New(), uuid.New()
	f.reject(t, legacyToken, other, ErrConflict)
	ack := f.inspect
	ack.Operation, ack.PublicationID = "acknowledge", uuid.New()
	ack.InspectionID = f.check(t, f.inspect, ReadinessResult{State: "pending"})
	wrong := ack
	wrong.InstanceID = uuid.New()
	f.reject(t, f.token, wrong, ErrUnauthorized)
	wrong = ack
	wrong.AgentOrigin = "https://other.example.test"
	f.reject(t, f.token, wrong, ErrUnauthorized)
	wrong = ack
	wrong.BindingGeneration = uuid.New()
	f.reject(t, f.token, wrong, ErrConflict)
	pool := f.harness.ApplicationPool()
	next := sha256.Sum256([]byte("synthetic second session"))
	if _, err := pool.Exec(ctx, `WITH challenge AS (
  INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,reader_capabilities,purpose,status,issued_at,expires_at,consumed_at)
  SELECT gen_random_uuid(),device_id,id,sha256(uuid_send(id)),sha256(uuid_send(id)),ARRAY[]::text[],'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '5 minutes',clock_timestamp()
  FROM device_keys WHERE device_id=$1 RETURNING id,device_id,key_id)
  INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,reader_capabilities,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
  SELECT gen_random_uuid(),device_id,key_id,id,ARRAY[]::text[],$2,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '3 hours' FROM challenge`, ack.DeviceID, next[:]); err != nil {
		t.Fatal(err)
	}
	f.reject(t, next[:], ack, ErrConflict)
	if _, err := pool.Exec(ctx, `UPDATE device_sessions SET status='revoked',revoked_at=clock_timestamp() WHERE token_digest=$1`, f.token); err != nil {
		t.Fatal(err)
	}
	f.reject(t, f.token, ack, ErrUnauthorized)
	f.token = next[:]
	refused := f.inspect
	refused.Operation, refused.Reason = "refuse", "history-missing"
	terminal := ReadinessResult{State: "refused", Reason: refused.Reason}
	f.check(t, refused, terminal)
	f.check(t, f.inspect, terminal)
}

func TestScriptReadinessTransactionConcurrentInspections(t *testing.T) {
	t.Parallel()
	f := newReadinessFixture(t)
	ctx := t.Context()
	type outcome struct {
		result ReadinessResult
		err    error
	}
	replies := make(chan outcome, 2)
	for range 2 {
		go func() {
			result, err := f.ingress.ReconcileScriptReadiness(ctx, f.token, f.inspect)
			replies <- outcome{result, err}
		}()
	}
	first, second := <-replies, <-replies
	if first.err != nil || second.err != nil || first.result.State != "pending" || second.result.State != "pending" || first.result.InspectionID == second.result.InspectionID {
		t.Fatal("concurrent inspections did not return fresh pending results")
	}
	ack := f.inspect
	ack.Operation, ack.PublicationID = "acknowledge", uuid.New()
	var current uuid.UUID
	if err := f.harness.ApplicationPool().QueryRow(ctx, `SELECT candidate.id
		FROM managed_script_readiness r JOIN device_sessions s USING(device_id)
		CROSS JOIN (VALUES ($3::uuid), ($4::uuid)) AS candidate(id)
		WHERE r.device_id=$1 AND r.inspection_digest=sha256(
			convert_to('brewmdm.script-readiness.inspect','UTF8') || decode('00','hex') || uuid_send(r.instance_id) || uuid_send(r.device_id)
			|| uuid_send(s.id) || uuid_send($2) || uuid_send(candidate.id) || convert_to($5,'UTF8'))`,
		ack.DeviceID, ack.BindingGeneration, first.result.InspectionID, second.result.InspectionID, ack.AgentOrigin).Scan(&current); err != nil {
		t.Fatal(err)
	}
	if current == first.result.InspectionID {
		first, second = second, first
	}
	ack.InspectionID = first.result.InspectionID
	f.reject(t, f.token, ack, ErrConflict)
	ack.InspectionID = second.result.InspectionID
	f.check(t, ack, ReadinessResult{State: "eligible", PublicationID: ack.PublicationID})
}
