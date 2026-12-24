package retention_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/device"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/retention"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestTransientRetentionCannotMintFromDeletedDeviceSessionReceiptReplay(t *testing.T) {
	t.Parallel()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatalf("load canonical retention schema: %v", err)
	}
	harness := testdb.StartWithSchema(t, source)
	ctx := context.Background()

	deviceID, keyID := seedReplayDevice(ctx, t, harness)
	challenge, err := device.NewAuthenticationChallengeService(harness.ApplicationPool(), nil).Issue(ctx, device.AuthenticationChallengeRequest{
		UnsignedBody: []byte(`{"deviceId":"` + deviceID + `","keyId":"` + keyID + `"}`),
	})
	if err != nil {
		t.Fatalf("issue device-session challenge: %v", err)
	}
	request := device.AuthenticationSessionRequest{
		DeviceID: deviceID, KeyID: keyID, ChallengeID: challenge.ChallengeID,
		IdempotencyDigest: endpoint.IdempotencyDigest([]byte("deleted-device-session-receipt")),
		UnsignedBody:      []byte(`{"messageType":"proof-submission"}`),
	}
	authentication := device.NewAuthenticationSessionService(harness.ApplicationPool(), audit.NewPostgresAppender(), nil)
	issued, err := authentication.Complete(ctx, request, acceptingReplayProofVerifier{})
	if err != nil || issued.CredentialState != endpoint.CredentialIssued || issued.SessionToken == "" {
		t.Fatalf("issue session credentialState=%q tokenPresent=%t err=%v", issued.CredentialState, issued.SessionToken != "", err)
	}
	var challengeStatus string
	var challengeLifetimeSeconds int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT status, extract(epoch FROM expires_at - issued_at)::integer
		FROM device_authentication_challenges
		WHERE id = $1
	`, challenge.ChallengeID).Scan(&challengeStatus, &challengeLifetimeSeconds); err != nil {
		t.Fatalf("read consumed device-session challenge: %v", err)
	}
	if challengeStatus != "consumed" || challengeLifetimeSeconds != 300 {
		t.Fatalf("device-session challenge status=%q lifetimeSeconds=%d, want consumed/300", challengeStatus, challengeLifetimeSeconds)
	}
	if _, err := harness.AdminPool().Exec(ctx, `
		UPDATE device_sessions
		SET created_at = clock_timestamp() - interval '8 days', last_seen_at = clock_timestamp() - interval '8 days',
			idle_expires_at = clock_timestamp() - interval '8 days', absolute_expires_at = clock_timestamp() - interval '8 days'
		WHERE id = $1;
		UPDATE device_authentication_challenges
		SET issued_at = clock_timestamp() - interval '8 days' - interval '1 second', expires_at = clock_timestamp() - interval '8 days'
		WHERE id = $2`, pgx.QueryExecModeSimpleProtocol, issued.Receipt.SessionID, challenge.ChallengeID); err != nil {
		t.Fatalf("age issued authority: %v", err)
	}

	if _, err := retention.NewService(harness.ApplicationPool(), replayRetentionAppender{}).Run(ctx, retention.RunInput{
		RunID: uuid.NewString(), Class: retention.TransientAuthDeviceState, Policy: replayRetentionPolicy{window: time.Minute, batch: 50},
	}); err != nil {
		t.Fatalf("retain stale device authority: %v", err)
	}
	var receipts, sessions int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT (SELECT count(*) FROM device_authority_receipts WHERE idempotency_digest = $1),
		       (SELECT count(*) FROM device_sessions WHERE id = $2)
	`, []byte(request.IdempotencyDigest), issued.Receipt.SessionID).Scan(&receipts, &sessions); err != nil {
		t.Fatalf("read deleted replay authority: %v", err)
	}
	if receipts != 0 || sessions != 0 {
		t.Fatalf("stale replay authority receipts=%d sessions=%d, want neither", receipts, sessions)
	}

	verifier := &mustNotRunReplayProofVerifier{}
	replay, err := authentication.Complete(ctx, request, verifier)
	if verifier.called {
		t.Fatal("replay reached proof verification after a consumed challenge")
	}
	if !errors.Is(err, device.ErrDeviceAuthenticationUnavailable) || replay.SessionToken != "" {
		t.Fatalf("single-use 300-second challenge replay error=%v tokenPresent=%t; want refusal without token", err, replay.SessionToken != "")
	}
	var minted int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_sessions`).Scan(&minted); err != nil {
		t.Fatalf("count sessions after refused replay: %v", err)
	}
	if minted != 0 {
		t.Fatalf("refused replay minted %d session(s)", minted)
	}
}

type replayRetentionPolicy struct {
	window time.Duration
	batch  int
}

func (policy replayRetentionPolicy) Window(retention.Class) (time.Duration, bool) {
	return policy.window, true
}
func (policy replayRetentionPolicy) BatchSize(retention.Class) (int, bool) { return policy.batch, true }

type replayRetentionAppender struct{}

func (replayRetentionAppender) AppendRetentionMaintenance(context.Context, pgx.Tx, retention.AuditRecord) error {
	return nil
}

type acceptingReplayProofVerifier struct{}

func (acceptingReplayProofVerifier) Verify(context.Context, endpoint.ProofExpectation) error {
	return nil
}

type mustNotRunReplayProofVerifier struct{ called bool }

func (verifier *mustNotRunReplayProofVerifier) Verify(context.Context, endpoint.ProofExpectation) error {
	verifier.called = true
	return nil
}

func seedReplayDevice(ctx context.Context, t *testing.T, harness *testdb.Harness) (string, string) {
	t.Helper()
	deviceID, keyID := uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, last_seen_at, platform, homebrew_prefix)
		VALUES ($1, 'retention replay device', 'test', 'active', gen_random_uuid(), clock_timestamp(), clock_timestamp(), 'macos', '/opt/homebrew');
		INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at)
		VALUES ($2, $1, 1, '\\x41'::bytea, 'active', clock_timestamp())
	`, pgx.QueryExecModeSimpleProtocol, deviceID, keyID); err != nil {
		t.Fatalf("seed active replay device: %v", err)
	}
	return deviceID, keyID
}
