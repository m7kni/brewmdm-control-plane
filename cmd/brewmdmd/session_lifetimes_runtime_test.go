package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// seedAgedConsoleSession stores a general session with real browser
// credentials, signed in createdAgo ago and last used lastSeenAgo ago, with the
// expiry the shipped 30-minute idle and 12-hour absolute lifetimes gave it.
// The digests follow the auth package's domain-separated session digests.
func seedAgedConsoleSession(ctx context.Context, t *testing.T, harness *testdb.Harness, createdAgo, lastSeenAgo time.Duration) auth.SessionCredentials {
	t.Helper()
	credentials, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := func(domain string, value []byte) []byte {
		sum := sha256.Sum256(append(append([]byte(domain), 0), value...))
		return sum[:]
	}
	userID, sessionID := uuid.New(), uuid.New()
	pool := harness.ApplicationPool()
	if _, err := pool.Exec(ctx, "INSERT INTO users(id, role, state, created_at) VALUES ($1, 'operator', 'active', clock_timestamp())", userID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at)
VALUES($1,$2,'general',$3,$4,
	clock_timestamp() - make_interval(secs => $5), clock_timestamp() - make_interval(secs => $5), clock_timestamp() - make_interval(secs => $6),
	clock_timestamp() - make_interval(secs => $6) + interval '30 minutes', clock_timestamp() - make_interval(secs => $5) + interval '12 hours')`,
		sessionID, userID, digest("brewmdm.session-token/v1", credentials.SessionToken), digest("brewmdm.session-csrf/v1", credentials.CSRFToken),
		createdAgo.Seconds(), lastSeenAgo.Seconds()); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, pool, sessionID)
	return credentials
}

// #1567 AC1, AC2 and AC3: composed as main composes it, the session gate reads
// the Owner's idle timeout on every request. A console session idle for 20
// minutes is live under the shipped 30-minute default; once an Owner sets 15
// minutes in Settings, that same session is ended at its next request with no
// restart, the browser that presents it is told it timed out, and the change is
// audited with its value before and after.
func TestOwnerSetSessionIdleTimeoutReachesExistingSessionsAtTheirNextRequest(t *testing.T) {
	ctx := context.Background()
	harness := startLedgerSchemaHarness(t)
	owner := seedAuditStreamOwner(ctx, t, harness)
	settings := runtimesettings.NewStore(harness.ApplicationPool(), runtimesettings.Shipped)
	t.Cleanup(func() { auth.UseGeneralSessionLifetimes(nil) })
	installGeneralSessionLifetimes(settings)
	sessions := auth.NewStore(harness.ApplicationPool())

	live := seedAgedConsoleSession(ctx, t, harness, time.Hour, 20*time.Minute)
	if _, err := sessions.AuthorizeSession(ctx, live.SessionToken, live.CSRFToken, auth.GeneralSession); err != nil {
		t.Fatalf("a 20-minute idle session under the shipped default: %v", err)
	}
	idle := seedAgedConsoleSession(ctx, t, harness, time.Hour, 20*time.Minute)

	key := runtimesettings.SessionIdleTimeoutSeconds.Key()
	if _, err := settings.Update(ctx, owner, key, json.RawMessage("900"), 0); err != nil {
		t.Fatal(err)
	}
	if _, err := sessions.AuthorizeSession(ctx, idle.SessionToken, idle.CSRFToken, auth.GeneralSession); !errors.Is(err, auth.ErrSessionUnavailable) {
		t.Fatalf("after a 15-minute idle timeout, a 20-minute idle session authorised: %v", err)
	}
	view, err := sessions.GetBrowserSession(ctx, idle.SessionToken, idle.CSRFToken)
	if err != nil || view.Authenticated || view.EndReason != auth.SessionEndedIdleTimeout {
		t.Fatalf("session view = %#v, %v; want anonymous, ended by idle timeout", view, err)
	}
	// The session that made a request a moment ago is still live.
	if _, err := sessions.AuthorizeSession(ctx, live.SessionToken, live.CSRFToken, auth.GeneralSession); err != nil {
		t.Fatalf("an active session was ended by the shorter timeout: %v", err)
	}
	// A value outside the manifest bounds is refused and changes nothing.
	if _, err := settings.Update(ctx, owner, key, json.RawMessage("60"), 1); !errors.Is(err, runtimesettings.ErrInvalidValue) {
		t.Fatalf("a one-minute idle timeout was accepted: %v", err)
	}

	var before, after json.RawMessage
	if err := harness.MigrationPool().QueryRow(ctx, "SELECT data->'before', data->'after' FROM audit_events WHERE event_type = 'settings.runtime.changed' AND data->>'key' = $1", key).Scan(&before, &after); err != nil {
		t.Fatalf("read the audit fact: %v", err)
	}
	if string(before) != "1800" || string(after) != "900" {
		t.Fatalf("audit before/after = %s/%s, want 1800/900", before, after)
	}
}

// The gate holds a pool connection while it reads the lifetimes, so the read
// goes through that transaction: on a pool of one connection, a nested pool read
// would wait forever and refuse every request.
func TestSessionGateReadsTheLifetimesThroughItsTransactionOnAOneConnectionPool(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	harness := startLedgerSchemaHarness(t)
	credentials := seedAgedConsoleSession(ctx, t, harness, time.Minute, 0)
	config := harness.ApplicationPool().Config().Copy()
	config.MaxConns = 1
	single, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer single.Close()
	t.Cleanup(func() { auth.UseGeneralSessionLifetimes(nil) })
	installGeneralSessionLifetimes(runtimesettings.NewStore(single, runtimesettings.Shipped))
	if _, err := auth.NewStore(single).AuthorizeSession(ctx, credentials.SessionToken, credentials.CSRFToken, auth.GeneralSession); err != nil {
		t.Fatalf("AuthorizeSession on a one-connection pool: %v", err)
	}
}

// A settings store that cannot answer refuses the session rather than apply a
// default that may be longer than the stored value.
func TestSessionLifetimesSourceFailsClosedWhenTheSettingCannotBeRead(t *testing.T) {
	if _, err := generalSessionLifetimesSource(runtimesettings.NewStore(nil, runtimesettings.Shipped))(context.Background(), nil); err == nil {
		t.Fatal("an unreadable setting produced lifetimes")
	}
}

// settingsReads counts the statements that read the runtime settings table.
type settingsReads struct{ count atomic.Int64 }

func (reads *settingsReads) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if strings.Contains(data.SQL, "runtime_settings") {
		reads.count.Add(1)
	}
	return ctx
}

func (reads *settingsReads) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// The gate runs on every request, so it reads both lifetimes in one query.
func TestSessionGateReadsBothLifetimesInOneQuery(t *testing.T) {
	ctx := context.Background()
	harness := startLedgerSchemaHarness(t)
	credentials := seedAgedConsoleSession(ctx, t, harness, time.Minute, 0)
	reads := &settingsReads{}
	config := harness.ApplicationPool().Config().Copy()
	config.ConnConfig.Tracer = reads
	traced, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer traced.Close()
	t.Cleanup(func() { auth.UseGeneralSessionLifetimes(nil) })
	installGeneralSessionLifetimes(runtimesettings.NewStore(traced, runtimesettings.Shipped))
	if _, err := auth.NewStore(traced).AuthorizeSession(ctx, credentials.SessionToken, credentials.CSRFToken, auth.GeneralSession); err != nil {
		t.Fatal(err)
	}
	if got := reads.count.Load(); got != 1 {
		t.Fatalf("the session gate read the runtime settings %d times, want once", got)
	}
}

// Composed as main composes it, the read-only capability check a surface makes
// in its own snapshot reads the stored lifetimes too, on the application role
// and in a read-only transaction.
func TestReadOnlyCapabilityCheckHoldsTheSessionToTheStoredLifetimes(t *testing.T) {
	ctx := context.Background()
	harness := startLedgerSchemaHarness(t)
	owner := seedAuditStreamOwner(ctx, t, harness)
	settings := runtimesettings.NewStore(harness.ApplicationPool(), runtimesettings.Shipped)
	t.Cleanup(func() { auth.UseGeneralSessionLifetimes(nil) })
	installGeneralSessionLifetimes(settings)
	credentials := seedAgedConsoleSession(ctx, t, harness, time.Hour, 20*time.Minute)
	token := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), credentials.SessionToken...))
	var userID, sessionID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, "SELECT user_id, id FROM sessions WHERE token_digest = $1", token[:]).Scan(&userID, &sessionID); err != nil {
		t.Fatal(err)
	}
	check := func() error {
		tx, err := harness.ApplicationPool().BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		return auth.RequireSessionCapabilityRead(ctx, tx, userID, sessionID, time.Now(), authz.FleetRead)
	}
	if err := check(); err != nil {
		t.Fatalf("a 20-minute idle session under the shipped default: %v", err)
	}
	if _, err := settings.Update(ctx, owner, runtimesettings.SessionIdleTimeoutSeconds.Key(), json.RawMessage("300"), 0); err != nil {
		t.Fatal(err)
	}
	if err := check(); !errors.Is(err, auth.ErrSessionUnavailable) {
		t.Fatalf("after a 5-minute idle timeout: %v, want ErrSessionUnavailable", err)
	}
}
