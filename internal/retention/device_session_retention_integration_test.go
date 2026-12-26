package retention

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestTransientRetentionDeletesOnlyOldDeviceSessionReceiptsWithTheirSession(t *testing.T) {
	t.Parallel()
	harness := startTransientRetentionSchema(t)
	ctx := context.Background()

	oldSession := seedRetentionDeviceSession(ctx, t, harness, "8 days")
	oldReceipt := seedRetentionAuthorityReceipt(ctx, t, harness, oldSession, "device-session")
	freshSession := seedRetentionDeviceSession(ctx, t, harness, "6 days")
	freshReceipt := seedRetentionAuthorityReceipt(ctx, t, harness, freshSession, "device-session")
	unexpiredSession := seedRetentionDeviceSession(ctx, t, harness, "-1 hour")
	unexpiredReceipt := seedRetentionAuthorityReceipt(ctx, t, harness, unexpiredSession, "device-session")

	result, err := NewService(harness.ApplicationPool(), &recordingAppender{}).Run(ctx, RunInput{
		RunID: uuid.NewString(), Class: TransientAuthDeviceState, Policy: testPolicy{window: time.Minute, batch: 50},
	})
	if err != nil {
		t.Fatalf("transient Run(): %v", err)
	}
	if result.AffectedCount() != 2 {
		t.Fatalf("transient affected count = %d, want old receipt and session", result.AffectedCount())
	}
	assertRetentionRows(ctx, t, harness, oldSession, oldReceipt, 0, 0)
	assertRetentionRows(ctx, t, harness, freshSession, freshReceipt, 1, 1)
	assertRetentionRows(ctx, t, harness, unexpiredSession, unexpiredReceipt, 1, 1)
}

func TestTransientRetentionDeviceSessionReceiptDeletionRespectsPartialBatchCapacity(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name                                          string
		allocation, affectedCount, affectedUpperBound int
		firstSessions, secondSessions                 int
	}{
		{name: "one-row-allocation-admits-the-head-cost-two-pair", allocation: 1, affectedCount: 2, affectedUpperBound: 2, firstSessions: 0, secondSessions: 1},
		{name: "two-row-allocation-deletes-one-cost-two-pair", allocation: 2, affectedCount: 2, affectedUpperBound: 3, firstSessions: 0, secondSessions: 1},
		{name: "three-row-allocation-admits-two-cost-two-pairs", allocation: 3, affectedCount: 4, affectedUpperBound: 4, firstSessions: 0, secondSessions: 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			harness := startTransientRetentionSchema(t)
			ctx := context.Background()

			firstSession := seedRetentionDeviceSession(ctx, t, harness, "9 days")
			firstReceipt := seedRetentionAuthorityReceipt(ctx, t, harness, firstSession, "device-session")
			secondSession := seedRetentionDeviceSession(ctx, t, harness, "8 days")
			secondReceipt := seedRetentionAuthorityReceipt(ctx, t, harness, secondSession, "device-session")
			for _, session := range []retentionSession{firstSession, secondSession} {
				if _, err := harness.AdminPool().Exec(ctx, `
					UPDATE device_authentication_challenges
					SET status = 'pending', consumed_at = NULL, expires_at = clock_timestamp() + interval '1 hour'
					WHERE id = $1
				`, session.challengeID); err != nil {
					t.Fatalf("keep device authentication challenge live: %v", err)
				}
			}
			if _, err := harness.ApplicationPool().Exec(ctx, `
				INSERT INTO retention_maintenance_cursors (retention_class, next_step)
				VALUES ('transient-auth-device-state', 15)
			`); err != nil {
				t.Fatalf("position transient retention cursor: %v", err)
			}

			result, err := NewService(harness.ApplicationPool(), &recordingAppender{}).Run(ctx, RunInput{
				RunID: uuid.NewString(), Class: TransientAuthDeviceState, Policy: testPolicy{window: time.Minute, batch: test.allocation},
			})
			if err != nil {
				t.Fatalf("transient Run(): %v", err)
			}
			if result.AffectedCount() != int64(test.affectedCount) || result.AffectedCount() > int64(test.affectedUpperBound) {
				t.Fatalf("transient affected count = %d, want %d within allocation %d plus last admitted candidate cost minus one = %d", result.AffectedCount(), test.affectedCount, test.allocation, test.affectedUpperBound)
			}
			assertRetentionRows(ctx, t, harness, firstSession, firstReceipt, test.firstSessions, test.firstSessions)
			assertRetentionRows(ctx, t, harness, secondSession, secondReceipt, test.secondSessions, test.secondSessions)
		})
	}
}

func TestTransientRetentionKeepsOldSessionsWithOtherAuthorityReferences(t *testing.T) {
	t.Parallel()
	checkTransientRetentionKeepsOldSessionsWithOtherAuthorityReferences(t, nil)
}

func checkTransientRetentionKeepsOldSessionsWithOtherAuthorityReferences(t *testing.T, proof *retentionReferenceProof) {
	t.Helper()
	harness := startTransientRetentionSchema(t)
	ctx := context.Background()

	claimSession := seedRetentionDeviceSession(ctx, t, harness, "8 days")
	claimReceipt := seedRetentionClaimConsumptionReceipt(ctx, t, harness, claimSession)
	claimSessionReceipt := seedRetentionAuthorityReceipt(ctx, t, harness, claimSession, "device-session")
	rotationSession := seedRetentionDeviceSession(ctx, t, harness, "8 days")
	rotationID := seedRetentionRotationReference(ctx, t, harness, rotationSession)
	rotationSessionReceipt := seedRetentionAuthorityReceipt(ctx, t, harness, rotationSession, "device-session")
	bootstrapSession := seedRetentionDeviceSession(ctx, t, harness, "8 days")
	seedRetentionBootstrapEntitlement(ctx, t, harness, bootstrapSession)

	pool := harness.ApplicationPool()
	if proof != nil {
		pool = proof.pool(t, pool)
	}
	_, err := NewService(pool, &recordingAppender{}).Run(ctx, RunInput{
		RunID: uuid.NewString(), Class: TransientAuthDeviceState, Policy: testPolicy{window: time.Minute, batch: 50},
	})
	if err != nil {
		t.Fatalf("transient Run(): %v", err)
	}
	assertRetentionRows(ctx, t, harness, claimSession, claimReceipt, 1, 1)
	assertRetentionRows(ctx, t, harness, claimSession, claimSessionReceipt, 1, 1)
	var claims, rotations, entitlements int
	if err := harness.ApplicationPool().QueryRow(ctx, `
		SELECT
			(SELECT count(*) FROM device_enrollment_claims AS claim JOIN device_authority_receipts AS receipt ON receipt.claim_id = claim.id WHERE receipt.idempotency_digest = $1),
			(SELECT count(*) FROM device_key_rotation_operations WHERE id = $2),
			(SELECT count(*) FROM policy_bootstrap_entitlements WHERE enrollment_session_id = $3)
	`, claimReceipt, rotationID, bootstrapSession.id).Scan(&claims, &rotations, &entitlements); err != nil {
		t.Fatalf("read protected authority references: %v", err)
	}
	if claims != 1 || rotations != 1 || entitlements != 1 {
		t.Fatalf("protected references claim=%d rotation=%d entitlement=%d, want all retained", claims, rotations, entitlements)
	}
	assertRetentionRows(ctx, t, harness, rotationSession, rotationSessionReceipt, 1, 1)
	assertRetentionRows(ctx, t, harness, bootstrapSession, nil, 1, -1)
}

// These controls intentionally fail. Run each separately on the proof-only commit.
func TestTransientRetentionAuthorityReferenceControls(t *testing.T) {
	t.Parallel()
	for _, proof := range []retentionReferenceProof{
		{
			name:       "other_receipt",
			before:     "HAVING bool_and(receipt.operation = 'device-session')",
			after:      "HAVING bool_or(receipt.operation = 'device-session')",
			constraint: "device_authority_receipts_session_hierarchy_fkey",
		},
		{
			name: "rotation_reference",
			before: "\n      AND NOT EXISTS (SELECT 1 FROM device_key_rotation_operations AS op" +
				"\n                      WHERE op.initiating_session_id = s.id OR op.replacement_session_id = s.id)",
			constraint: "device_key_rotation_operation_initiating_session_fkey",
		},
	} {
		t.Run(proof.name, func(t *testing.T) {
			checkTransientRetentionKeepsOldSessionsWithOtherAuthorityReferences(t, &proof)
		})
	}
}

type retentionReferenceProof struct {
	name, before, after, constraint string
	rewrites, violations            int
}

func (proof *retentionReferenceProof) pool(t *testing.T, source *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()
	config := source.Config()
	config.ConnConfig.Tracer = proof
	pool, err := pgxpool.NewWithConfig(t.Context(), config)
	if err != nil {
		t.Fatalf("open retention control pool: %v", err)
	}
	t.Cleanup(pool.Close)
	t.Cleanup(func() {
		if proof.rewrites != 1 || proof.violations != 1 {
			t.Errorf("control rewrites=%d expected FK violations=%d, want one of each", proof.rewrites, proof.violations)
			return
		}
		t.Logf("one filter rewritten (%q -> %q); PostgreSQL 23503: %s", proof.before, proof.after, proof.constraint)
	})
	return pool
}

type retentionReferenceProofKey struct{}

func (proof *retentionReferenceProof) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if !strings.HasPrefix(data.SQL, "-- name: DeleteExpiredDeviceSessionsWithOnlyDeviceSessionReceipts :one\n") || len(data.Args) != 2 {
		return ctx
	}
	// pgx calls the tracer with the argument slice before scanning it for a
	// QueryRewriter. The wrapper restores the cutoff and leaves the batch size alone.
	data.Args[0] = retentionReferenceRewrite{proof: proof, cutoff: data.Args[0]}
	return context.WithValue(ctx, retentionReferenceProofKey{}, true)
}

func (proof *retentionReferenceProof) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	var err *pgconn.PgError
	if ctx.Value(retentionReferenceProofKey{}) == true && errors.As(data.Err, &err) && err.Code == "23503" && err.ConstraintName == proof.constraint {
		proof.violations++
	}
}

type retentionReferenceRewrite struct {
	proof  *retentionReferenceProof
	cutoff any
}

func (rewrite retentionReferenceRewrite) RewriteQuery(_ context.Context, _ *pgx.Conn, sql string, args []any) (string, []any, error) {
	proof := rewrite.proof
	if strings.Count(sql, proof.before) != 1 {
		return "", nil, errors.New("retention control filter did not match exactly once")
	}
	proof.rewrites++
	return strings.Replace(sql, proof.before, proof.after, 1), []any{rewrite.cutoff, args[0]}, nil
}

type retentionSession struct {
	id, deviceID, keyID, challengeID uuid.UUID
}

func seedRetentionDeviceSession(ctx context.Context, t *testing.T, harness *testdb.Harness, age string) retentionSession {
	t.Helper()
	session := retentionSession{id: uuid.New(), deviceID: uuid.New(), keyID: uuid.New(), challengeID: uuid.New()}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, platform, homebrew_prefix)
		VALUES ($1, 'retention device session ' || $1::uuid::text, 'test', 'active', gen_random_uuid(), clock_timestamp(), 'macos', '/opt/homebrew');
		INSERT INTO device_keys (id, device_id, generation, public_key, status, created_at)
		VALUES ($2, $1, 1, '\\x01'::bytea, 'active', clock_timestamp());
		INSERT INTO device_authentication_challenges (id, device_id, key_id, challenge_digest, body_digest, purpose, status, issued_at, expires_at, consumed_at)
		VALUES ($3, $1, $2, '\\x02'::bytea, '\\x03'::bytea, 'device-session', 'expired', clock_timestamp() - $4::interval - interval '1 second', clock_timestamp() - $4::interval, clock_timestamp() - $4::interval);
		INSERT INTO device_sessions (id, device_id, key_id, authentication_challenge_id, token_digest, status, created_at, last_seen_at, idle_expires_at, absolute_expires_at)
		VALUES ($5, $1, $2, $3, sha256(convert_to($5::text, 'UTF8')), 'expired', clock_timestamp() - $4::interval, clock_timestamp() - $4::interval, clock_timestamp() - $4::interval, clock_timestamp() - $4::interval)
	`, pgx.QueryExecModeSimpleProtocol, session.deviceID, session.keyID, session.challengeID, age, session.id); err != nil {
		t.Fatalf("seed retention device session: %v", err)
	}
	return session
}

func seedRetentionAuthorityReceipt(ctx context.Context, t *testing.T, harness *testdb.Harness, session retentionSession, operation string) []byte {
	t.Helper()
	digestID := uuid.New()
	digest := digestID[:]
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_authority_receipts (idempotency_digest, operation, device_id, key_id, session_id, request_fingerprint, receipt, created_at)
		VALUES ($1, $2, $3, $4, $5, '\\x05'::bytea, '{}'::jsonb, clock_timestamp())
	`, digest, operation, session.deviceID, session.keyID, session.id); err != nil {
		t.Fatalf("seed %s authority receipt: %v", operation, err)
	}
	return digest
}

func seedRetentionClaimConsumptionReceipt(ctx context.Context, t *testing.T, harness *testdb.Harness, session retentionSession) []byte {
	t.Helper()
	claimID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_enrollment_claims (
			id, reserved_device_id, reserved_key_id, secret_digest, locator_digest, public_key, key_fingerprint,
			proposed_name, endpoint_update_variant, device_identity_custody, status, created_at, expires_at
		) VALUES (
			$1, $2, $3, '\\x11'::bytea, '\\x12'::bytea, '\\x13'::bytea, '\\x14'::bytea,
			'retention claim', 'test', 'system-keychain-root-helper/v1', 'consumed', clock_timestamp() - interval '9 days', clock_timestamp() - interval '8 days'
		)
	`, claimID, session.deviceID, session.keyID); err != nil {
		t.Fatalf("seed retained claim: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO policy_signing_roots (
			epoch, instance_id, public_key, public_key_fingerprint, wrapping_key_version, nonce, ciphertext, tag, state, created_at
		) SELECT 1, instance_id, decode(repeat('06', 65), 'hex'), decode(repeat('07', 32), 'hex'), 1,
			decode(repeat('08', 12), 'hex'), decode(repeat('09', 32), 'hex'), decode(repeat('0a', 16), 'hex'), 'active', clock_timestamp()
		FROM brewmdm_instance_identity WHERE singleton
		ON CONFLICT (epoch) DO NOTHING
	`); err != nil {
		t.Fatalf("seed policy signing root: %v", err)
	}
	digestID := uuid.New()
	digest := digestID[:]
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_authority_receipts (
			idempotency_digest, operation, claim_id, device_id, key_id, session_id,
			device_authority_version, expected_policy_key_epoch, request_fingerprint, receipt, created_at
		) VALUES ($1, 'claim-consumption', $2, $3, $4, $5, 1, 1, '\\x15'::bytea, '{}'::jsonb, clock_timestamp())
	`, digest, claimID, session.deviceID, session.keyID, session.id); err != nil {
		t.Fatalf("seed claim-consumption receipt: %v", err)
	}
	return digest
}

func seedRetentionRotationReference(ctx context.Context, t *testing.T, harness *testdb.Harness, session retentionSession) uuid.UUID {
	t.Helper()
	operationID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_key_rotation_operations (
			id, device_id, current_key_id, new_key_id, initiating_session_id, proposed_public_key, proposed_key_fingerprint,
			initiation_body_digest, expected_authority_version, expected_generation, status, created_at, expires_at
		) VALUES ($1, $2, $3, $4, $5, '\\x21'::bytea, '\\x22'::bytea, '\\x23'::bytea, 1, 1, 'pending', clock_timestamp() - interval '9 days', clock_timestamp() + interval '1 hour')
	`, operationID, session.deviceID, session.keyID, uuid.New(), session.id); err != nil {
		t.Fatalf("seed rotation reference: %v", err)
	}
	return operationID
}

func seedRetentionBootstrapEntitlement(ctx context.Context, t *testing.T, harness *testdb.Harness, session retentionSession) {
	t.Helper()
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO policy_signing_roots (
			epoch, instance_id, public_key, public_key_fingerprint, wrapping_key_version, nonce, ciphertext, tag, state, created_at
		) SELECT 1, instance_id, decode(repeat('31', 65), 'hex'), decode(repeat('32', 32), 'hex'), 1,
			decode(repeat('33', 12), 'hex'), decode(repeat('34', 32), 'hex'), decode(repeat('35', 16), 'hex'), 'active', clock_timestamp()
		FROM brewmdm_instance_identity WHERE singleton
		ON CONFLICT (epoch) DO NOTHING;
		INSERT INTO policy_bootstrap_entitlements (
			device_id, key_id, enrollment_session_id, key_fingerprint, device_authority_version,
			expected_policy_key_epoch, canonical_origin, created_at
		) VALUES ($1, $2, $3, decode(repeat('36', 32), 'hex'), 1, 1, 'https://retention.test', clock_timestamp())
	`, pgx.QueryExecModeSimpleProtocol, session.deviceID, session.keyID, session.id); err != nil {
		t.Fatalf("seed bootstrap entitlement: %v", err)
	}
}

func assertRetentionRows(ctx context.Context, t *testing.T, harness *testdb.Harness, session retentionSession, receipt []byte, wantSessions, wantReceipts int) {
	t.Helper()
	var sessions int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_sessions WHERE id = $1`, session.id).Scan(&sessions); err != nil {
		t.Fatalf("count retained session: %v", err)
	}
	if sessions != wantSessions {
		t.Fatalf("session %s rows=%d, want %d", session.id, sessions, wantSessions)
	}
	if wantReceipts < 0 {
		return
	}
	var receipts int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_authority_receipts WHERE idempotency_digest = $1`, receipt).Scan(&receipts); err != nil {
		t.Fatalf("count retained receipt: %v", err)
	}
	if receipts != wantReceipts {
		t.Fatalf("session %s receipt rows=%d, want %d", session.id, receipts, wantReceipts)
	}
}
