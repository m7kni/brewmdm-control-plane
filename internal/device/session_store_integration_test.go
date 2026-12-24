package device

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

func TestResolveActiveSessionTouchesAtGeneratedCadenceAndCapsIdleAtAbsoluteExpiry(t *testing.T) {
	t.Parallel()
	harness := startDeviceSchema(t)
	ctx := context.Background()
	deviceID, keyID := seedManagedDevice(ctx, t, harness)
	tokenDigest := bytes.Repeat([]byte{31}, sha256.Size)
	sessionID, absoluteExpiry := seedTouchSession(ctx, t, harness, deviceID, keyID, tokenDigest)

	var first Session
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		first, err = ResolveActiveSession(ctx, tx, endpoint.SessionTokenDigest(tokenDigest))
		return err
	}); err != nil {
		t.Fatalf("ResolveActiveSession() touch: %v", err)
	}
	if first.ID != sessionID || first.DeviceID != deviceID || first.KeyID != keyID {
		t.Fatalf("resolved session lost hierarchy: %#v", first)
	}
	if len(first.ReaderCapabilities) != 1 || first.ReaderCapabilities[0] != deviceauthv2.UpgradeSafetyReaderCapabilityV1 {
		t.Fatalf("resolved capabilities = %v", first.ReaderCapabilities)
	}
	if !first.IdleExpiresAt.Equal(absoluteExpiry) {
		t.Fatalf("idle expiry = %v, want absolute cap %v", first.IdleExpiresAt, absoluteExpiry)
	}
	firstSeen := first.LastSeenAt
	var immediate Session
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		immediate, err = ResolveActiveSession(ctx, tx, endpoint.SessionTokenDigest(tokenDigest))
		return err
	}); err != nil {
		t.Fatalf("ResolveActiveSession() within cadence: %v", err)
	}
	if !immediate.LastSeenAt.Equal(firstSeen) || !immediate.IdleExpiresAt.Equal(first.IdleExpiresAt) {
		t.Fatalf("session touched inside generated cadence: first=%#v immediate=%#v", first, immediate)
	}
	first.ReaderCapabilities[0] = "mutated-by-caller"
	if len(immediate.ReaderCapabilities) != 1 || immediate.ReaderCapabilities[0] != deviceauthv2.UpgradeSafetyReaderCapabilityV1 {
		t.Fatalf("caller mutation escaped defensive copy: %v", immediate.ReaderCapabilities)
	}
}

func TestResolveActiveSessionLocksEndpointBeforeSession(t *testing.T) {
	t.Parallel()
	harness := startDeviceSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	deviceID, keyID := seedManagedDevice(ctx, t, harness)
	tokenDigest := bytes.Repeat([]byte{34}, sha256.Size)
	_, _ = seedTouchSession(ctx, t, harness, deviceID, keyID, tokenDigest)

	blocker, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin endpoint blocker: %v", err)
	}
	defer func() { _ = blocker.Rollback(context.Background()) }()
	if _, err := blocker.Exec(ctx, `SELECT id FROM managed_endpoints WHERE id = $1 FOR UPDATE`, deviceID); err != nil {
		t.Fatalf("lock endpoint: %v", err)
	}

	started := make(chan uint32, 1)
	resolved := make(chan error, 1)
	go func() {
		resolved <- store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			started <- tx.Conn().PgConn().PID()
			_, err := ResolveActiveSession(ctx, tx, endpoint.SessionTokenDigest(tokenDigest))
			return err
		})
	}()
	pid := <-started
	for {
		var waiting bool
		if err := harness.AdminPool().QueryRow(ctx, `SELECT COALESCE(wait_event_type = 'Lock', false) FROM pg_stat_activity WHERE pid = $1`, pid).Scan(&waiting); err != nil {
			t.Fatalf("read session resolver wait state: %v", err)
		}
		if waiting {
			break
		}
		select {
		case err := <-resolved:
			t.Fatalf("session resolver completed before endpoint blocker released: %v", err)
		case <-ctx.Done():
			t.Fatal("session resolver did not wait on endpoint lock")
		case <-time.After(10 * time.Millisecond):
		}
	}

	probe, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin session probe: %v", err)
	}
	_, err = probe.Exec(ctx, `SELECT id FROM device_sessions WHERE token_digest = $1 FOR UPDATE NOWAIT`, tokenDigest)
	_ = probe.Rollback(context.Background())
	if err != nil {
		_, blocked := blocker.Exec(ctx, `SELECT id FROM device_sessions WHERE token_digest = $1 FOR UPDATE`, tokenDigest)
		if blocked != nil {
			var postgresError *pgconn.PgError
			if errors.As(blocked, &postgresError) && postgresError.Code == "40P01" {
				t.Fatalf("session-before-endpoint ordering produced PostgreSQL deadlock SQLSTATE %s", postgresError.Code)
			}
			t.Fatalf("session-before-endpoint ordering blocked endpoint-first transaction: %v", blocked)
		}
		if commitErr := blocker.Commit(ctx); commitErr != nil {
			t.Fatalf("release old-order endpoint blocker: %v", commitErr)
		}
		if resolveErr := <-resolved; resolveErr != nil {
			t.Fatalf("session-before-endpoint ordering aborted resolver: %v", resolveErr)
		}
		t.Fatal("session was locked before endpoint, preserving the deadlock cycle")
	}
	if _, err := blocker.Exec(ctx, `SELECT id FROM device_sessions WHERE token_digest = $1 FOR UPDATE`, tokenDigest); err != nil {
		t.Fatalf("lock session after endpoint: %v", err)
	}
	if err := blocker.Commit(ctx); err != nil {
		t.Fatalf("release ordered locks: %v", err)
	}
	if err := <-resolved; err != nil {
		t.Fatalf("session resolver after ordered interleaving: %v", err)
	}
}

func TestResolveActiveSessionsForSameDeviceSerializeAtEndpoint(t *testing.T) {
	t.Parallel()
	harness := startDeviceSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	deviceID, keyID := seedManagedDevice(ctx, t, harness)
	firstToken := bytes.Repeat([]byte{35}, sha256.Size)
	secondToken := bytes.Repeat([]byte{36}, sha256.Size)
	_, _ = seedTouchSession(ctx, t, harness, deviceID, keyID, firstToken)
	_, _ = seedTouchSession(ctx, t, harness, deviceID, keyID, secondToken)

	firstLocked := make(chan struct{})
	releaseFirst := make(chan struct{})
	firstResult := make(chan error, 1)
	go func() {
		firstResult <- store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			if _, err := ResolveActiveSession(ctx, tx, endpoint.SessionTokenDigest(firstToken)); err != nil {
				return err
			}
			close(firstLocked)
			select {
			case <-releaseFirst:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	select {
	case <-firstLocked:
	case <-ctx.Done():
		t.Fatal("first same-device session did not lock endpoint")
	}

	secondResult := make(chan error, 1)
	go func() {
		secondResult <- store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			_, err := ResolveActiveSession(ctx, tx, endpoint.SessionTokenDigest(secondToken))
			return err
		})
	}()
	select {
	case err := <-secondResult:
		t.Fatalf("second same-device session passed the held endpoint: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	close(releaseFirst)
	if err := <-firstResult; err != nil {
		t.Fatalf("first same-device session: %v", err)
	}
	if err := <-secondResult; err != nil {
		t.Fatalf("second same-device session: %v", err)
	}
}

func TestClassifySessionStoreErrorKeepsRetriableDatabaseFailuresDistinct(t *testing.T) {
	t.Parallel()
	for _, test := range []struct {
		name string
		err  error
		want error
	}{
		{name: "serialization", err: &pgconn.PgError{Code: "40001"}, want: ErrSessionRetriable},
		{name: "deadlock", err: &pgconn.PgError{Code: "40P01"}, want: ErrSessionRetriable},
		{name: "lock unavailable", err: &pgconn.PgError{Code: "55P03"}, want: ErrSessionUnavailable},
		{name: "generic", err: errors.New("storage failure"), want: ErrSessionUnavailable},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := classifySessionStoreError(test.err); !errors.Is(got, test.want) {
				t.Fatalf("classifySessionStoreError(%v) = %v, want %v", test.err, got, test.want)
			}
		})
	}
}

func TestReaderCapabilityStateIsImmutableToApplicationRole(t *testing.T) {
	t.Parallel()
	harness := startDeviceSchema(t)
	ctx := context.Background()
	deviceID, keyID := seedManagedDevice(ctx, t, harness)
	tokenDigest := bytes.Repeat([]byte{33}, sha256.Size)
	sessionID, _ := seedTouchSession(ctx, t, harness, deviceID, keyID, tokenDigest)

	if _, err := harness.AdminPool().Exec(ctx, `UPDATE device_authentication_challenges SET reader_capabilities = ARRAY[$2] WHERE device_id = $1`, deviceID, deviceauthv2.UpgradeSafetyReaderCapabilityV1); err != nil {
		t.Fatalf("seed challenge capabilities: %v", err)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE device_sessions SET reader_capabilities = ARRAY[$2] WHERE id = $1`, sessionID, deviceauthv2.UpgradeSafetyReaderCapabilityV1); err != nil {
		t.Fatalf("seed session capabilities: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_authentication_challenges SET reader_capabilities = ARRAY[]::text[] WHERE device_id = $1`, deviceID); err == nil {
		t.Fatal("application role changed challenge capabilities")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_sessions SET reader_capabilities = ARRAY[]::text[] WHERE id = $1`, sessionID); err == nil {
		t.Fatal("application role changed session capabilities")
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_authentication_challenges SET status = 'failed' WHERE device_id = $1`, deviceID); err != nil {
		t.Fatalf("application role could not update challenge status: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_sessions SET last_seen_at = last_seen_at WHERE id = $1`, sessionID); err != nil {
		t.Fatalf("application role could not touch session: %v", err)
	}

	var challengeCapabilities, sessionCapabilities []string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT reader_capabilities FROM device_authentication_challenges WHERE device_id = $1`, deviceID).Scan(&challengeCapabilities); err != nil {
		t.Fatalf("read challenge capabilities: %v", err)
	}
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT reader_capabilities FROM device_sessions WHERE id = $1`, sessionID).Scan(&sessionCapabilities); err != nil {
		t.Fatalf("read session capabilities: %v", err)
	}
	if len(challengeCapabilities) != 1 || challengeCapabilities[0] != deviceauthv2.UpgradeSafetyReaderCapabilityV1 || len(sessionCapabilities) != 1 || sessionCapabilities[0] != deviceauthv2.UpgradeSafetyReaderCapabilityV1 {
		t.Fatalf("immutable capabilities changed challenge=%v session=%v", challengeCapabilities, sessionCapabilities)
	}
}

func TestResolveActiveSessionExpiryAndRevocationAreNonEnumeratingAndDoNotTouch(t *testing.T) {
	t.Parallel()
	harness := startDeviceSchema(t)
	ctx := context.Background()
	deviceID, keyID := seedManagedDevice(ctx, t, harness)
	tokenDigest := bytes.Repeat([]byte{32}, sha256.Size)
	sessionID, _ := seedTouchSession(ctx, t, harness, deviceID, keyID, tokenDigest)
	var originalLastSeen time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `UPDATE device_sessions SET idle_expires_at = clock_timestamp() - make_interval(secs => $2) WHERE id = $1 RETURNING last_seen_at`, sessionID, int64(deviceauthv2.DeviceAuthenticationV2DeviceSessionIdleTouchIntervalSeconds)).Scan(&originalLastSeen); err != nil {
		t.Fatalf("expire session: %v", err)
	}
	expiredErr := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := ResolveActiveSession(ctx, tx, endpoint.SessionTokenDigest(tokenDigest))
		return err
	})
	if !errors.Is(expiredErr, ErrSessionUnavailable) {
		t.Fatalf("expired session = %v, want generic unavailable", expiredErr)
	}
	var afterExpiry time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT last_seen_at FROM device_sessions WHERE id = $1`, sessionID).Scan(&afterExpiry); err != nil {
		t.Fatalf("read expired session: %v", err)
	}
	if !afterExpiry.Equal(originalLastSeen) {
		t.Fatal("expired session was touched")
	}
	if _, err := harness.AdminPool().Exec(ctx, `
		UPDATE device_sessions
		SET idle_expires_at = clock_timestamp() + make_interval(secs => $2),
		    absolute_expires_at = clock_timestamp() + make_interval(secs => $3)
		WHERE id = $1`, sessionID,
		int64(deviceauthv2.DeviceAuthenticationV2DeviceSessionIdleLifetimeSeconds),
		int64(deviceauthv2.DeviceAuthenticationV2DeviceSessionAbsoluteLifetimeSeconds)); err != nil {
		t.Fatalf("restore active session time: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_keys SET status = 'revoked', revoked_at = clock_timestamp() WHERE id = $1`, keyID); err != nil {
		t.Fatalf("revoke key: %v", err)
	}
	revokedErr := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := ResolveActiveSession(ctx, tx, endpoint.SessionTokenDigest(tokenDigest))
		return err
	})
	if !errors.Is(revokedErr, ErrSessionUnavailable) || revokedErr.Error() != expiredErr.Error() {
		t.Fatalf("session errors enumerated state: expired=%v revoked=%v", expiredErr, revokedErr)
	}
}

func seedTouchSession(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID, keyID string, tokenDigest []byte) (string, time.Time) {
	t.Helper()
	challengeID, sessionID := uuid.NewString(), uuid.NewString()
	var now time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatalf("read PostgreSQL seed time: %v", err)
	}
	cadence := time.Duration(deviceauthv2.DeviceAuthenticationV2DeviceSessionIdleTouchIntervalSeconds) * time.Second
	idleLifetime := time.Duration(deviceauthv2.DeviceAuthenticationV2DeviceSessionIdleLifetimeSeconds) * time.Second
	absoluteLifetime := time.Duration(deviceauthv2.DeviceAuthenticationV2DeviceSessionAbsoluteLifetimeSeconds) * time.Second
	absoluteExpiry := now.Add(idleLifetime / 2)
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_authentication_challenges (
		  id, device_id, key_id, challenge_digest, body_digest, purpose, status,
		  issued_at, expires_at, consumed_at
		) VALUES ($1, $2, $3, $4, $5, 'device-session', 'consumed', $6, $7, $6)`,
		challengeID, deviceID, keyID, []byte("challenge"), []byte("body"), now.Add(-cadence), now.Add(absoluteLifetime)); err != nil {
		t.Fatalf("seed consumed authentication challenge: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_sessions (
		  id, device_id, key_id, authentication_challenge_id, token_digest, status,
		  reader_capabilities, created_at, last_seen_at, idle_expires_at, absolute_expires_at
		) VALUES ($1, $2, $3, $4, $5, 'active', ARRAY[$6], $7, $8, $9, $10)`,
		sessionID, deviceID, keyID, challengeID, tokenDigest, deviceauthv2.UpgradeSafetyReaderCapabilityV1, now.Add(-cadence), now.Add(-cadence), absoluteExpiry, absoluteExpiry); err != nil {
		t.Fatalf("seed touchable session: %v", err)
	}
	return sessionID, absoluteExpiry.UTC()
}
