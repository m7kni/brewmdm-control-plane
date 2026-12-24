package store_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

var errAcquireProbe = errors.New("acquire probe sql-marker value-marker driver-marker")

type failingAcquirer struct{}

func (failingAcquirer) Acquire(context.Context) (*pgxpool.Conn, error) {
	return nil, errAcquireProbe
}

type canceledAcquirer struct{}

func (canceledAcquirer) Acquire(ctx context.Context) (*pgxpool.Conn, error) {
	return nil, ctx.Err()
}

type joinedFailureAcquirer struct{}

func (joinedFailureAcquirer) Acquire(ctx context.Context) (*pgxpool.Conn, error) {
	return nil, errors.Join(ctx.Err(), errAcquireProbe)
}

func TestWithTxDomainDistinguishesCancellationFromIndependentAcquireFailure(t *testing.T) {
	for _, test := range []struct {
		name        string
		acquirer    store.Acquirer
		wantFailure bool
		wantError   error
	}{
		{name: "canceled acquire", acquirer: canceledAcquirer{}, wantError: context.Canceled},
		{name: "independent acquire failure", acquirer: failingAcquirer{}, wantFailure: true, wantError: errAcquireProbe},
		{name: "joined independent failure", acquirer: joinedFailureAcquirer{}, wantFailure: true, wantError: errAcquireProbe},
	} {
		t.Run(test.name, func(t *testing.T) {
			var logs bytes.Buffer
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			ctx = obs.WithLogger(ctx, slog.New(slog.NewJSONHandler(&logs, nil)))
			err := store.WithTxDomain(ctx, obs.TransactionDomainApplication, test.acquirer, pgx.TxOptions{}, func(pgx.Tx) error { return nil })
			if !errors.Is(err, test.wantError) {
				t.Fatalf("WithTxDomain() error = %v, want %v", err, test.wantError)
			}
			hasFailure := strings.Contains(logs.String(), string(obs.EventTransactionFailed))
			if hasFailure != test.wantFailure {
				t.Fatalf("transaction failure event = %t, want %t; log: %s", hasFailure, test.wantFailure, logs.String())
			}
		})
	}
}

func TestWithTxAcquiresConnectionForLifecycleControl(t *testing.T) {
	t.Parallel()

	err := store.WithTx(context.Background(), failingAcquirer{}, pgx.TxOptions{}, func(pgx.Tx) error { return nil })
	if !errors.Is(err, errAcquireProbe) {
		t.Fatalf("WithTx() error = %v, want acquire failure", err)
	}
}

func TestWithTxDomainRecordsClosedAttributionWithoutRawErrorDetail(t *testing.T) {
	t.Parallel()

	var logs bytes.Buffer
	ctx := obs.WithLogger(context.Background(), slog.New(slog.NewJSONHandler(&logs, nil)))
	err := store.WithTxDomain(ctx, obs.TransactionDomainOutbox, failingAcquirer{}, pgx.TxOptions{}, func(pgx.Tx) error { return nil })
	if !errors.Is(err, errAcquireProbe) {
		t.Fatalf("WithTxDomain() error = %v, want acquire failure", err)
	}
	var record map[string]any
	if err := json.Unmarshal(logs.Bytes(), &record); err != nil {
		t.Fatalf("decode log %q: %v", logs.String(), err)
	}
	if record["event.kind"] != string(obs.EventTransactionFailed) || record["store.transaction.domain"] != string(obs.TransactionDomainOutbox) || record["store.transaction.phase"] != string(obs.TransactionAcquire) {
		t.Fatalf("transaction failure record = %#v", record)
	}
	for _, forbidden := range []string{"acquire probe", "sql-marker", "value-marker", "driver-marker"} {
		if strings.Contains(logs.String(), forbidden) {
			t.Fatalf("transaction failure log leaked %q: %s", forbidden, logs.String())
		}
	}
}

func TestWithTxRollsBackCallbackFailure(t *testing.T) {
	t.Parallel()
	harness := testdb.StartEmpty(t)
	ctx := context.Background()
	_, err := harness.AdminPool().Exec(ctx, "CREATE TABLE rollback_probe (value text NOT NULL)")
	if err != nil {
		t.Fatalf("create probe: %v", err)
	}

	want := errors.New("stop")
	err = store.WithTx(ctx, harness.AdminPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "INSERT INTO rollback_probe (value) VALUES ('must-not-commit')"); err != nil {
			return err
		}
		return want
	})
	if !errors.Is(err, want) {
		t.Fatalf("WithTx() error = %v, want callback error", err)
	}
	var count int
	if err := harness.AdminPool().QueryRow(ctx, "SELECT count(*) FROM rollback_probe").Scan(&count); err != nil {
		t.Fatalf("count probe: %v", err)
	}
	if count != 0 {
		t.Fatalf("rollback probe count = %d", count)
	}
}

func TestWithTxOperationFailureEmitsClosedValueFreeEvent(t *testing.T) {
	t.Parallel()
	harness := testdb.StartEmpty(t)
	var logs bytes.Buffer
	ctx := obs.WithLogger(context.Background(), slog.New(slog.NewJSONHandler(&logs, nil)))
	want := errors.New("sql-marker value-marker identifier-marker")
	err := store.WithTx(ctx, harness.AdminPool(), pgx.TxOptions{}, func(pgx.Tx) error { return want })
	if !errors.Is(err, want) {
		t.Fatalf("WithTx() error = %v, want operation failure", err)
	}
	var record map[string]any
	if err := json.Unmarshal(logs.Bytes(), &record); err != nil {
		t.Fatalf("decode log %q: %v", logs.String(), err)
	}
	if record["event.kind"] != string(obs.EventTransactionFailed) || record["store.transaction.domain"] != string(obs.TransactionDomainApplication) || record["store.transaction.phase"] != string(obs.TransactionOperation) {
		t.Fatalf("transaction failure record = %#v", record)
	}
	for _, forbidden := range []string{"sql-marker", "value-marker", "identifier-marker"} {
		if strings.Contains(logs.String(), forbidden) {
			t.Fatalf("transaction failure log leaked %q: %s", forbidden, logs.String())
		}
	}
}

func TestWithTxCommitsSuccessfulOperation(t *testing.T) {
	t.Parallel()
	harness := testdb.StartEmpty(t)
	ctx := context.Background()
	if _, err := harness.AdminPool().Exec(ctx, "CREATE TABLE commit_probe (value text NOT NULL)"); err != nil {
		t.Fatalf("create probe: %v", err)
	}

	if err := store.WithTx(ctx, harness.AdminPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, "INSERT INTO commit_probe (value) VALUES ('committed')")
		return err
	}); err != nil {
		t.Fatalf("WithTx() error = %v", err)
	}
	var count int
	if err := harness.AdminPool().QueryRow(ctx, "SELECT count(*) FROM commit_probe").Scan(&count); err != nil {
		t.Fatalf("count probe: %v", err)
	}
	if count != 1 {
		t.Fatalf("commit probe count = %d, want 1", count)
	}
}

func TestWithTxDiscardsClosedConnection(t *testing.T) {
	t.Parallel()
	harness := testdb.StartEmpty(t)
	ctx := context.Background()
	var poisonedPID uint32
	want := errors.New("poison transaction")
	err := store.WithTx(ctx, harness.AdminPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		poisonedPID = tx.Conn().PgConn().PID()
		if err := tx.Conn().PgConn().Close(ctx); err != nil {
			return err
		}
		return want
	})
	if !errors.Is(err, want) {
		t.Fatalf("WithTx() error = %v, want poison cause", err)
	}

	var replacementPID uint32
	if err := store.WithTx(ctx, harness.AdminPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		replacementPID = tx.Conn().PgConn().PID()
		return nil
	}); err != nil {
		t.Fatalf("WithTx() replacement error = %v", err)
	}
	if replacementPID == poisonedPID {
		t.Fatalf("poisoned connection PID %d was reused", poisonedPID)
	}
}

func TestDatabaseNowComesFromTransaction(t *testing.T) {
	t.Parallel()
	harness := testdb.StartEmpty(t)
	ctx := context.Background()

	var first, second time.Time
	err := store.WithTx(ctx, harness.AdminPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		var err error
		first, err = store.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		second, err = store.DatabaseNow(ctx, tx)
		return err
	})
	if err != nil {
		t.Fatalf("WithTx() error = %v", err)
	}
	if first.IsZero() || second.IsZero() || second.Before(first) {
		t.Fatalf("database times are invalid: first=%v second=%v", first, second)
	}
}

func TestAcquireLocksRejectsUnorderedKeysBeforeQuery(t *testing.T) {
	t.Parallel()

	err := store.AcquireLocks(context.Background(), nil, []store.LockKey{
		{Namespace: 20, Value: 1},
		{Namespace: 10, Value: 1},
	})
	if !errors.Is(err, store.ErrLockOrder) {
		t.Fatalf("AcquireLocks() error = %v, want ErrLockOrder", err)
	}
}

func TestAcquireLocksUsesTransactionScopedAdvisoryLocks(t *testing.T) {
	t.Parallel()
	harness := testdb.StartEmpty(t)
	ctx := context.Background()

	err := store.WithTx(ctx, harness.AdminPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return store.AcquireLocks(ctx, tx, []store.LockKey{
			{Namespace: 10, Value: 1},
			{Namespace: 10, Value: 2},
		})
	})
	if err != nil {
		t.Fatalf("AcquireLocks() error = %v", err)
	}
}

func TestAcquireLocksSerializesConcurrentTransactions(t *testing.T) {
	t.Parallel()
	harness := testdb.StartEmpty(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	key := []store.LockKey{{Namespace: 10, Value: 1}}
	firstLocked := make(chan struct{})
	releaseFirst := make(chan struct{})
	secondLocked := make(chan struct{})
	firstResult := make(chan error, 1)
	secondResult := make(chan error, 1)

	go func() {
		firstResult <- store.WithTx(ctx, harness.AdminPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			if err := store.AcquireLocks(ctx, tx, key); err != nil {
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
		t.Fatal("first transaction did not acquire lock")
	}

	go func() {
		secondResult <- store.WithTx(ctx, harness.AdminPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			if err := store.AcquireLocks(ctx, tx, key); err != nil {
				return err
			}
			close(secondLocked)
			return nil
		})
	}()
	select {
	case <-secondLocked:
		t.Fatal("second transaction acquired a held advisory lock")
	case <-time.After(200 * time.Millisecond):
	}
	close(releaseFirst)
	select {
	case <-secondLocked:
	case <-ctx.Done():
		t.Fatal("second transaction did not acquire released advisory lock")
	}
	if err := <-firstResult; err != nil {
		t.Fatalf("first transaction: %v", err)
	}
	if err := <-secondResult; err != nil {
		t.Fatalf("second transaction: %v", err)
	}
}

// A connection left by the old primary can close between pool checkout
// and BEGIN. The driver then reports a plain error without a SQLSTATE.
type disconnectedPool struct{ *pgxpool.Pool }

func (p disconnectedPool) Acquire(ctx context.Context) (*pgxpool.Conn, error) {
	c, err := p.Pool.Acquire(ctx)
	if err != nil {
		return nil, err
	}
	if err := c.Conn().Close(ctx); err != nil {
		c.Release()
		return nil, err
	}
	return c, nil
}
func TestFailoverDropsAPooledConnectionBeforeBegin(t *testing.T) {
	t.Parallel()
	pool := testdb.StartEmpty(t).AdminPool()
	calls := 0
	work := func(pgx.Tx) error { calls++; return nil }
	err := store.WithTx(t.Context(), disconnectedPool{pool}, pgx.TxOptions{}, work)
	if !store.ConnectionInterrupted(err) || calls != 0 {
		t.Fatalf("failed BEGIN returned %v, calls %d, want connection loss before work", err, calls)
	}
	if err := store.WithTx(t.Context(), pool, pgx.TxOptions{}, work); err != nil || calls != 1 {
		t.Fatalf("new transaction returned %v, calls %d, want one", err, calls)
	}
}

func TestQueryFailurePreservesOnlyPureInterruptions(t *testing.T) {
	t.Parallel()
	unavailable := errors.New("service unavailable")
	for _, cause := range []error{context.Canceled, context.DeadlineExceeded} {
		mapped := store.QueryFailure(errors.Join(cause, cause), unavailable)
		if !errors.Is(mapped, unavailable) || !errors.Is(mapped, cause) || mapped.Error() != unavailable.Error() {
			t.Errorf("lost interruption or domain failure for %v", cause)
		}
		if mixed := store.QueryFailure(errors.Join(cause, errAcquireProbe), unavailable); mixed != unavailable { //nolint:errorlint // A mixed failure must return only the domain sentinel.
			t.Errorf("independent failure classified as %v", cause)
		}
	}
}
