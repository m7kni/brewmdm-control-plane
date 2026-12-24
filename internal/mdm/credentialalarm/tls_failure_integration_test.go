package credentialalarm_test

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/credentialalarm"
	"github.com/m7kni/brewmdm-control-plane/internal/notification"
)

// Fail inside the real escalation transaction, rather than returning a canned
// driver error: the failed publication must roll back the alarm claim too.
type databaseFailurePublisher struct{}

func (databaseFailurePublisher) PublishInTx(ctx context.Context, tx pgx.Tx, _ notification.EventType, _ string) error {
	_, err := tx.Exec(ctx, `SELECT 1/0`)
	return err
}

// Expire only the real probe's context, leaving the report transaction live so
// a database context error cannot stand in for the probe deadline under test.
type expiredContextProbe struct{ *credentialalarm.OriginProbe }

func (probe expiredContextProbe) ChainExpiry(ctx context.Context) (time.Time, error) {
	probeCtx, cancel := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer cancel()
	return probe.OriginProbe.ChainExpiry(probeCtx)
}

func TestTLSFailureCausesCrossProbeAndReportBoundary(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	pool := startAlarmDatabase(ctx, t)
	service, err := notification.NewService(pool, unusedCipher{})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := "https://" + listener.Addr().String()
	if err := listener.Close(); err != nil {
		t.Fatal(err)
	}
	probe, err := credentialalarm.NewOriginProbe(closed)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("network", func(t *testing.T) {
		recorded, err := credentialalarm.ReportTLSChainExpiry(ctx, pool, probe, service)
		if recorded || err == nil || credentialalarm.ClassifyTLSFailure(err) != credentialalarm.FailureCauseNetwork {
			t.Fatalf("network report = (%v, %v), cause %q", recorded, err, credentialalarm.ClassifyTLSFailure(err))
		}
		if got := count(ctx, t, pool, `SELECT (SELECT count(*) FROM mdm_tls_chain_observations)+(SELECT count(*) FROM mdm_credential_expiry_alarms)`); got != 0 {
			t.Fatalf("network failure persisted %d observations/claims", got)
		}

	})
	t.Run("probe deadline", func(t *testing.T) {
		recorded, err := credentialalarm.ReportTLSChainExpiry(ctx, pool, expiredContextProbe{probe}, service)
		if recorded || !errors.Is(err, context.DeadlineExceeded) || credentialalarm.ClassifyTLSFailure(err) != credentialalarm.FailureCauseDeadline {
			t.Fatalf("deadline report = (%v, %v), cause %q, want deadline", recorded, err, credentialalarm.ClassifyTLSFailure(err))
		}
		if got := count(ctx, t, pool, `SELECT (SELECT count(*) FROM mdm_tls_chain_observations)+(SELECT count(*) FROM mdm_credential_expiry_alarms)`); got != 0 {
			t.Fatalf("probe deadline persisted %d observations/claims", got)
		}
	})
	t.Run("database escalation", func(t *testing.T) {
		// Seed an old observation to escalate while the actual TLS probe fails
		// verification against system roots. No failed probe may refresh this row.
		if _, err := pool.Exec(ctx, `INSERT INTO mdm_tls_chain_observations(singleton,expires_at,observed_at) VALUES(true,clock_timestamp()-interval '1 hour',clock_timestamp()-interval '1 day')`); err != nil {
			t.Fatal(err)
		}
		var before time.Time
		if err := pool.QueryRow(ctx, `SELECT observed_at FROM mdm_tls_chain_observations`).Scan(&before); err != nil {
			t.Fatal(err)
		}
		server := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		defer server.Close()
		probe, err = credentialalarm.NewOriginProbe(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		recorded, err := credentialalarm.ReportTLSChainExpiry(ctx, pool, probe, databaseFailurePublisher{})
		var pgError *pgconn.PgError
		if recorded || !errors.Is(err, credentialalarm.ErrTLSChainUnverified) || !errors.As(err, &pgError) || pgError.Code != "22012" || credentialalarm.ClassifyTLSFailure(err) != credentialalarm.FailureCauseDatabase {
			t.Fatalf("escalation report = (%v, %v), cause %q, want joined verification/database failure classified database", recorded, err, credentialalarm.ClassifyTLSFailure(err))
		}
		if got := count(ctx, t, pool, `SELECT count(*) FROM mdm_tls_chain_observations WHERE observed_at=$1`, before); got != 1 {
			t.Fatal("failed verification refreshed observation")
		}
		if got := count(ctx, t, pool, `SELECT count(*) FROM mdm_credential_expiry_alarms`); got != 0 {
			t.Fatal("failed escalation committed a claim")
		}
	})
}
