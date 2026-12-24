package transport

import (
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

func TestPostgresAuthorityResolverClassifiesAuthorityWithoutTouchingSession(t *testing.T) {
	ctx := context.Background()
	harness := startAuthoritySchema(t)
	token := make([]byte, int(deviceauthv2.DeviceAuthenticationV2CredentialBytes))
	for index := range token {
		token[index] = byte(index + 1)
	}
	endpointID, keyID, sessionID := seedAuthority(ctx, t, harness, token)
	resolver := NewPostgresAuthorityResolver(harness.ApplicationPool())
	var before time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT last_seen_at FROM device_sessions WHERE id=$1`, sessionID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(token)
	binding, err := resolver.Resolve(ctx, endpoint.SessionTokenDigest(digest[:]))
	if err != nil {
		t.Fatalf("Resolve(active): %v", err)
	}
	if binding.EndpointID != endpointID || binding.KeyID != keyID || binding.SessionID != sessionID {
		t.Fatalf("binding=%+v", binding)
	}
	var after time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT last_seen_at FROM device_sessions WHERE id=$1`, sessionID).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if !after.Equal(before) {
		t.Fatalf("resolver touched last_seen: before=%v after=%v", before, after)
	}
	for _, update := range []struct{ query, subject string }{
		{`UPDATE device_sessions SET status='revoked' WHERE id=$1`, "session"},
		{`UPDATE managed_endpoints SET status='revoked' WHERE id=$1`, "endpoint"},
		{`UPDATE device_keys SET status='revoked' WHERE id=$1`, "key"},
		{`UPDATE device_sessions SET idle_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, "session"},
		{`UPDATE device_sessions SET absolute_expires_at=clock_timestamp()-interval '1 second', idle_expires_at=clock_timestamp()-interval '2 seconds' WHERE id=$1`, "session"},
	} {
		harness = startAuthoritySchema(t)
		resolver = NewPostgresAuthorityResolver(harness.ApplicationPool())
		endpointID, keyID, sessionID = seedAuthority(ctx, t, harness, token)
		argument := sessionID
		if update.subject == "endpoint" {
			argument = endpointID
		}
		if update.subject == "key" {
			argument = keyID
		}
		if _, err := harness.ApplicationPool().Exec(ctx, update.query, argument); err != nil {
			t.Fatal(err)
		}
		if _, err := resolver.Resolve(ctx, endpoint.SessionTokenDigest(digest[:])); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("Resolve(inactive)=%v", err)
		}
	}
	if _, err := harness.MigrationPool().Exec(ctx, `REVOKE SELECT ON device_sessions FROM brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	if _, err := resolver.Resolve(ctx, endpoint.SessionTokenDigest(digest[:])); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Resolve(permission denied)=%v", err)
	}
}

func startAuthoritySchema(t *testing.T) *testdb.Harness {
	t.Helper()
	files := fstest.MapFS{}
	for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql", "000000000040_endpoint_device.sql"} {
		content, err := readAuthoritySchemaFile(name)
		if err != nil {
			t.Fatal(err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatal(err)
	}
	return testdb.StartWithSchema(t, source)
}

func readAuthoritySchemaFile(name string) ([]byte, error) {
	switch name {
	case "000000000000_common.sql":
		return os.ReadFile("../../db/schema/000000000000_common.sql")
	case "000000000010_crypto.sql":
		return os.ReadFile("../../db/schema/000000000010_crypto.sql")
	case "000000000020_auth.sql":
		return os.ReadFile("../../db/schema/000000000020_auth.sql")
	case "000000000030_audit_outbox.sql":
		return os.ReadFile("../../db/schema/000000000030_audit_outbox.sql")
	case "000000000040_endpoint_device.sql":
		return os.ReadFile("../../db/schema/000000000040_endpoint_device.sql")
	default:
		return nil, fs.ErrNotExist
	}
}

func seedAuthority(ctx context.Context, t *testing.T, harness *testdb.Harness, token []byte) (string, string, string) {
	t.Helper()
	endpointID, keyID, challengeID, sessionID := uuid.NewString(), uuid.NewString(), uuid.NewString(), uuid.NewString()
	digest := sha256.Sum256(token)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at)VALUES($1,'transport authority','test','active',clock_timestamp())`, endpointID); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at)VALUES($1,$2,1,$3,'active',clock_timestamp())`, keyID, endpointID, []byte("transport-key")); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_authentication_challenges(id,device_id,key_id,challenge_digest,body_digest,purpose,status,issued_at,expires_at,consumed_at)VALUES($1,$2,$3,$4,$5,'device-session','consumed',clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp())`, challengeID, endpointID, keyID, []byte("challenge"), []byte("body")); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_sessions(id,device_id,key_id,authentication_challenge_id,token_digest,status,created_at,last_seen_at,idle_expires_at,absolute_expires_at)VALUES($1,$2,$3,$4,$5,'active',clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 hour')`, sessionID, endpointID, keyID, challengeID, digest[:]); err != nil {
		t.Fatal(err)
	}
	return endpointID, keyID, sessionID
}

// The probe is true exactly for the target states the two offer queries select
// from (operation targets queued, offered, acknowledged; tap targets queued,
// offered), is scoped to the one endpoint, and takes no lock of its own.
func TestHasPendingOfferMatchesOfferableStates(t *testing.T) {
	harness := startTapTransportSchema(t)
	ctx := context.Background()
	ownerID, _ := seedTapTransportOwner(ctx, t, harness)
	resolver := NewPostgresAuthorityResolver(harness.ApplicationPool())
	seededPolicy := false
	newEndpoint := func(label string) (command.DeviceBinding, []byte) {
		t.Helper()
		endpointID, keyID, sessionID := seedTapTransportEndpoint(ctx, t, harness, ownerID, []byte("probe-token-"+label))
		if !seededPolicy {
			seedTapTransportPolicy(ctx, t, harness, endpointID, ownerID)
			seededPolicy = true
		} else if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest) VALUES($1,1,1,1,clock_timestamp(),$2,$3,$4,$5)`, endpointID, tapTransportDigest("effective-"+label), tapTransportDigest("policy-envelope"), []byte("transport"), tapTransportDigest("transport-"+label)); err != nil {
			t.Fatalf("seed %s policy bundle: %v", label, err)
		}
		return command.DeviceBinding{EndpointID: endpointID, KeyID: keyID, SessionID: sessionID}, tapTransportDigest("policy-envelope")
	}
	assertProbe := func(label string, binding command.DeviceBinding, want bool) {
		t.Helper()
		got, err := resolver.HasPendingOffer(ctx, binding)
		if err != nil {
			t.Fatalf("HasPendingOffer(%s): %v", label, err)
		}
		if got != want {
			t.Fatalf("HasPendingOffer(%s) = %t, want %t", label, got, want)
		}
	}

	idle, _ := newEndpoint("idle")
	assertProbe("endpoint with no targets", idle, false)

	for _, state := range []string{"queued", "offered", "acknowledged", "running", "cancelled", "expired", "succeeded", "failed", "target-authority-revoked"} {
		binding, policyDigest := newEndpoint("operation-" + state)
		seedProbeOperationTarget(ctx, t, harness, ownerID, binding, policyDigest, state)
		assertProbe("operation target "+state, binding, state == "queued" || state == "offered" || state == "acknowledged")
	}
	for _, state := range []string{"queued", "offered", "succeeded", "failed"} {
		binding, policyDigest := newEndpoint("tap-" + state)
		seedProbeTapTarget(ctx, t, harness, ownerID, binding, policyDigest, state)
		assertProbe("tap target "+state, binding, state == "queued" || state == "offered")
	}
	assertProbe("endpoint with no targets beside other endpoints' targets", idle, false)

	if _, err := resolver.HasPendingOffer(ctx, command.DeviceBinding{}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("HasPendingOffer(empty binding) = %v, want ErrUnavailable", err)
	}
	if _, err := (*PostgresAuthorityResolver)(nil).HasPendingOffer(ctx, idle); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("HasPendingOffer(nil resolver) = %v, want ErrUnavailable", err)
	}
}

func seedProbeOperationTarget(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID string, binding command.DeviceBinding, policyDigest []byte, state string) {
	t.Helper()
	pool := harness.ApplicationPool()
	operationID, attemptID := uuid.NewString(), uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO operations (id, creator_kind, creator_user_id, command_kind, package_kind, package_identity, target_snapshot_digest, target_snapshot_json, request_digest, request_json, protocol_version, created_at, expires_at) VALUES ($1,'console-user',$2,'homebrew-install','formula',$3,$4,$5,$6,$5,1,clock_timestamp(),clock_timestamp()+interval '1 hour')`, operationID, ownerID, "formula-"+state, tapTransportDigest("snapshot-"+state), []byte(`{}`), tapTransportDigest("request-"+state)); err != nil {
		t.Fatalf("seed %s operation: %v", state, err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO operation_targets (operation_id,endpoint_id,active_key_id,active_key_fingerprint,authority_version,policy_effective_revision,policy_envelope_digest,state,next_eligible_at,created_at) VALUES ($1,$2,$3,$4,1,1,$5,'queued',clock_timestamp(),clock_timestamp())`, operationID, binding.EndpointID, binding.KeyID, []byte("probe-fingerprint"), policyDigest); err != nil {
		t.Fatalf("seed %s target: %v", state, err)
	}
	switch state {
	case "queued":
	case "offered", "acknowledged", "running":
		if _, err := pool.Exec(ctx, `INSERT INTO operation_delivery_attempts (id,operation_id,endpoint_id,attempt_number,offer_digest,offer_json,state,offered_at,lease_expires_at) VALUES ($1,$2,$3,1,$4,$5,'offered',clock_timestamp(),clock_timestamp()+interval '1 hour')`, attemptID, operationID, binding.EndpointID, tapTransportDigest("offer-"+state), []byte(`{}`)); err != nil {
			t.Fatalf("seed %s delivery attempt: %v", state, err)
		}
		if _, err := pool.Exec(ctx, `UPDATE operation_targets SET state=$3,current_delivery_attempt_id=$4 WHERE operation_id=$1 AND endpoint_id=$2`, operationID, binding.EndpointID, state, attemptID); err != nil {
			t.Fatalf("activate %s target: %v", state, err)
		}
	default:
		if _, err := pool.Exec(ctx, `UPDATE operation_targets SET state=$3,terminal_at=clock_timestamp(),terminal_disposition=$3 WHERE operation_id=$1 AND endpoint_id=$2`, operationID, binding.EndpointID, state); err != nil {
			t.Fatalf("terminate %s target: %v", state, err)
		}
	}
}

func seedProbeTapTarget(ctx context.Context, t *testing.T, harness *testdb.Harness, ownerID string, binding command.DeviceBinding, policyDigest []byte, state string) {
	t.Helper()
	pool := harness.ApplicationPool()
	operationID, attemptID := uuid.NewString(), uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO tap_operations (id,tap_name,git_remote_url,connection_trust,credential_handoff,target_snapshot_digest,target_snapshot_json,created_by_user_id,created_at,request_digest,request_json) VALUES ($1,$2,'https://git.example.com/owner/tools.git','https-system-pki-same-origin/v1','none',$3,$4,$5,clock_timestamp(),$6,$4)`, operationID, "owner/tools-"+state, tapTransportDigest("tap-snapshot-"+state), []byte(`{}`), ownerID, tapTransportDigest("tap-request-"+state)); err != nil {
		t.Fatalf("seed %s tap operation: %v", state, err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO tap_operation_targets (operation_id,endpoint_id,active_key_id,active_key_fingerprint,authority_version,policy_effective_revision,policy_envelope_digest,state,created_at) VALUES ($1,$2,$3,$4,1,1,$5,'queued',clock_timestamp())`, operationID, binding.EndpointID, binding.KeyID, []byte("probe-fingerprint"), policyDigest); err != nil {
		t.Fatalf("seed %s tap target: %v", state, err)
	}
	if state == "queued" {
		return
	}
	terminal := state == "succeeded" || state == "failed"
	attemptState := "offered"
	if terminal {
		attemptState = "completed"
	}
	if _, err := pool.Exec(ctx, `INSERT INTO tap_operation_delivery_attempts (id,operation_id,endpoint_id,offer_digest,offer_json,state,offered_at,lease_expires_at,completed_at) VALUES ($1,$2,$3,$4,$5,$6,clock_timestamp(),clock_timestamp()+interval '1 hour',CASE WHEN $6='completed' THEN clock_timestamp() END)`, attemptID, operationID, binding.EndpointID, tapTransportDigest("tap-offer-"+state), []byte(`{}`), attemptState); err != nil {
		t.Fatalf("seed %s tap delivery attempt: %v", state, err)
	}
	query := `UPDATE tap_operation_targets SET state=$3,current_delivery_attempt_id=$4 WHERE operation_id=$1 AND endpoint_id=$2`
	if terminal {
		query = `UPDATE tap_operation_targets SET state=$3,current_delivery_attempt_id=$4,terminal_at=clock_timestamp(),terminal_disposition=$3 WHERE operation_id=$1 AND endpoint_id=$2`
	}
	if _, err := pool.Exec(ctx, query, operationID, binding.EndpointID, state, attemptID); err != nil {
		t.Fatalf("move %s tap target: %v", state, err)
	}
}
