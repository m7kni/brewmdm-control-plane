package deviceliveness

import (
	"context"
	"errors"
	"os"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestRecordAuthoritativeActivityIsMonotonicAndActiveOnly(t *testing.T) {
	harness := startSchema(t)
	ctx := context.Background()
	deviceID := uuid.NewString()
	var seeded time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `
		INSERT INTO managed_endpoints (
			id, name, endpoint_update_variant, status,
			enrollment_approving_owner_user_id, created_at, last_seen_at
		) VALUES ($1, 'liveness endpoint', 'test', 'active', gen_random_uuid(),
			clock_timestamp(), clock_timestamp() - interval '1 day')
		RETURNING last_seen_at`, deviceID).Scan(&seeded); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	var initialFirstSeen *time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT first_authoritative_activity_at FROM managed_endpoints WHERE id = $1`, deviceID).Scan(&initialFirstSeen); err != nil {
		t.Fatalf("read initial authoritative activity: %v", err)
	}
	if initialFirstSeen != nil {
		t.Fatalf("initial authoritative activity = %s, want null", *initialFirstSeen)
	}

	var advanced time.Time
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		advanced, err = RecordAuthoritativeActivity(ctx, tx, deviceID)
		return err
	}); err != nil {
		t.Fatalf("RecordAuthoritativeActivity() old timestamp: %v", err)
	}
	if !advanced.After(seeded) {
		t.Fatalf("last seen did not advance: seeded=%s advanced=%s", seeded, advanced)
	}
	var firstSeen time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT first_authoritative_activity_at FROM managed_endpoints WHERE id = $1`, deviceID).Scan(&firstSeen); err != nil {
		t.Fatalf("read first authoritative activity: %v", err)
	}
	if !firstSeen.Equal(advanced) {
		t.Fatalf("first authoritative activity = %s, want first last-seen advance %s", firstSeen, advanced)
	}

	var future time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `UPDATE managed_endpoints SET last_seen_at = clock_timestamp() + interval '1 day' WHERE id = $1 RETURNING last_seen_at`, deviceID).Scan(&future); err != nil {
		t.Fatalf("seed future last seen: %v", err)
	}
	if err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		observed, err := RecordAuthoritativeActivity(ctx, tx, deviceID)
		if err != nil {
			return err
		}
		if !observed.Equal(future) {
			t.Fatalf("monotonic touch moved future timestamp: got=%s want=%s", observed, future)
		}
		return nil
	}); err != nil {
		t.Fatalf("RecordAuthoritativeActivity() future timestamp: %v", err)
	}
	var retainedFirstSeen time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT first_authoritative_activity_at FROM managed_endpoints WHERE id = $1`, deviceID).Scan(&retainedFirstSeen); err != nil {
		t.Fatalf("read retained authoritative activity: %v", err)
	}
	if !retainedFirstSeen.Equal(firstSeen) {
		t.Fatalf("first authoritative activity moved: got=%s want=%s", retainedFirstSeen, firstSeen)
	}

	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE managed_endpoints SET status = 'revoked', revoked_at = clock_timestamp() WHERE id = $1`, deviceID); err != nil {
		t.Fatalf("revoke endpoint: %v", err)
	}
	err := store.WithTx(ctx, harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := RecordAuthoritativeActivity(ctx, tx, deviceID)
		return err
	})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("revoked activity error = %v, want unavailable", err)
	}
}

func TestAuthoritativeActivityWritesAtMostOncePerWindow(t *testing.T) {
	harness := startSchema(t)
	ctx := context.Background()
	pool := harness.ApplicationPool()
	id := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, last_seen_at) VALUES ($1, 'liveness endpoint', 'test', 'active', gen_random_uuid(), clock_timestamp(), clock_timestamp())`, id); err != nil {
		t.Fatal(err)
	}
	touch := func(id string) (time.Time, error) {
		var seen time.Time
		err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			var err error
			seen, err = RecordAuthoritativeActivity(ctx, tx, id)
			return err
		})
		return seen, err
	}
	first, err := touch(id)
	if err != nil {
		t.Fatal(err)
	}
	var firstActivity time.Time
	var xmin string
	if err := pool.QueryRow(ctx, `SELECT first_authoritative_activity_at, xmin::text FROM managed_endpoints WHERE id = $1`, id).Scan(&firstActivity, &xmin); err != nil {
		t.Fatal(err)
	}
	if !first.Equal(firstActivity) {
		t.Fatalf("first activity = %v, last seen = %v", firstActivity, first)
	}
	second, err := touch(id)
	if err != nil {
		t.Fatal(err)
	}
	var stored time.Time
	var nextXmin string
	if err := pool.QueryRow(ctx, `SELECT last_seen_at, xmin::text FROM managed_endpoints WHERE id = $1`, id).Scan(&stored, &nextXmin); err != nil {
		t.Fatal(err)
	}
	if xmin != nextXmin || !first.Equal(second) || !first.Equal(stored) {
		t.Fatalf("inside window wrote row or changed timestamp: xmin %s -> %s, first %v returned %v stored %v", xmin, nextXmin, first, second, stored)
	}
	if _, err := pool.Exec(ctx, `UPDATE managed_endpoints SET last_seen_at = clock_timestamp() - interval '61 seconds', first_authoritative_activity_at = clock_timestamp() - interval '62 seconds' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT last_seen_at, xmin::text FROM managed_endpoints WHERE id = $1`, id).Scan(&stored, &xmin); err != nil {
		t.Fatal(err)
	}
	after, err := touch(id)
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT xmin::text FROM managed_endpoints WHERE id = $1`, id).Scan(&nextXmin); err != nil {
		t.Fatal(err)
	}
	if !after.After(stored) || xmin == nextXmin {
		t.Fatalf("after window did not write: %v -> %v, xmin %s -> %s", stored, after, xmin, nextXmin)
	}
	if _, err := pool.Exec(ctx, `UPDATE managed_endpoints SET status = 'revoked', revoked_at = clock_timestamp() WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	for _, refused := range []string{id, uuid.NewString()} {
		if _, err := touch(refused); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("refused endpoint: got %v", err)
		}
	}
}

func TestActivityRetainsAuthorityAgainstRetirement(t *testing.T) {
	harness := startSchema(t)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	pool := harness.ApplicationPool()
	id := uuid.NewString()
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints (id, name, endpoint_update_variant, status, enrollment_approving_owner_user_id, created_at, last_seen_at, first_authoritative_activity_at) VALUES ($1, 'liveness endpoint', 'test', 'active', gen_random_uuid(), clock_timestamp(), clock_timestamp(), clock_timestamp() - interval '1 second')`, id); err != nil {
		t.Fatal(err)
	}
	activityTx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = activityTx.Rollback(context.Background()) }()
	if _, err := RecordAuthoritativeActivity(ctx, activityTx, id); err != nil {
		t.Fatal(err)
	}
	retireTx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = retireTx.Rollback(context.Background()) }()
	if _, err := retireTx.Exec(ctx, `SET LOCAL lock_timeout = '250ms'`); err != nil {
		t.Fatal(err)
	}
	_, err = retireTx.Exec(ctx, `UPDATE managed_endpoints SET status = 'revoked', revoked_at = clock_timestamp() WHERE id = $1`, id)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Fatalf("retirement should hit row lock timeout, got %v", err)
	}
	if err := retireTx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := activityTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	retireTx, err = pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = retireTx.Rollback(context.Background()) }()
	if _, err := retireTx.Exec(ctx, `UPDATE managed_endpoints SET status = 'revoked', revoked_at = clock_timestamp() WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	result := make(chan error, 1)
	go func() {
		result <- store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) error {
			_, err := RecordAuthoritativeActivity(ctx, tx, id)
			return err
		})
	}()
	// The conflicting retirement holds the row; activity must not report success before it commits.
	select {
	case err := <-result:
		t.Fatalf("activity returned while retirement held row: %v", err)
	case <-time.After(250 * time.Millisecond):
	}
	if err := retireTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, ErrUnavailable) {
		t.Fatalf("activity after retirement = %v, want unavailable", err)
	}
}

func startSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	files := fstest.MapFS{}
	for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql", "000000000040_endpoint_device.sql", "000000000041_device_revocation.sql", "000000000084_endpoint_liveness.sql", "000000000098_endpoint_first_activity.sql"} {
		content, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- static test-owned fragment names.
		if err != nil {
			t.Fatalf("read schema fragment %s: %v", name, err)
		}
		files[name] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build test schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}
