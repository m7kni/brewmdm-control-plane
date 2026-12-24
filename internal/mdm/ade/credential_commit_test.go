package ade

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type commitArmTracer struct {
	sql   string
	armed *atomic.Bool
}
type commitArmContextKey struct{}

func (t commitArmTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, commitArmContextKey{}, strings.Contains(d.SQL, t.sql))
}
func (t commitArmTracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryEndData) {
	if armed, _ := ctx.Value(commitArmContextKey{}).(bool); armed && d.Err == nil {
		t.armed.Store(true)
	}
}

// A byte-transparent local PG proxy drops the backend COMMIT CommandComplete,
// AFTER PostgreSQL committed but BEFORE pgx observes any acknowledgment. It
// neither logs nor inspects startup credentials, bind values or result rows.
func lostCommitPool(ctx context.Context, t *testing.T, f *onboardFixture, armSQL string) (*pgxpool.Pool, *atomic.Bool) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var armed, dropped atomic.Bool
	upstream := net.JoinHostPort(f.h.ApplicationPool().Config().ConnConfig.Host, strconv.Itoa(int(f.h.ApplicationPool().Config().ConnConfig.Port)))
	var workers sync.WaitGroup
	var sockets sync.Map
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer func() { _ = client.Close() }()
				server, err := net.DialTimeout("tcp", upstream, 5*time.Second)
				if err != nil {
					return
				}
				defer func() { _ = server.Close() }()
				sockets.Store(client, server)
				defer sockets.Delete(client)
				_ = client.SetDeadline(time.Now().Add(20 * time.Second))
				_ = server.SetDeadline(time.Now().Add(20 * time.Second))
				sent := make(chan struct{})
				go func() { _, _ = io.Copy(server, client); close(sent) }()
				defer func() { _ = client.Close(); _ = server.Close(); <-sent }()
				for {
					var header [5]byte
					if _, err = io.ReadFull(server, header[:]); err != nil {
						return
					}
					length := binary.BigEndian.Uint32(header[1:])
					if length < 4 || length > 1<<24 {
						return
					}
					payload := make([]byte, int(length)-4)
					if _, err = io.ReadFull(server, payload); err != nil {
						return
					}
					if header[0] == 'C' && bytes.Equal(payload, []byte("COMMIT\x00")) && armed.CompareAndSwap(true, false) {
						dropped.Store(true)
						return
					}
					if _, err = client.Write(header[:]); err != nil {
						return
					}
					if _, err = client.Write(payload); err != nil {
						return
					}
				}
			}()
		}
	}()
	config := f.h.ApplicationPool().Config()
	config.MaxConns = 1
	config.MinConns = 0
	host, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	config.ConnConfig.Host = host
	config.ConnConfig.Port = uint16(parsed)
	config.ConnConfig.TLSConfig = nil
	config.ConnConfig.Fallbacks = nil
	config.ConnConfig.Tracer = commitArmTracer{armSQL, &armed}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
		sockets.Range(func(k, v any) bool { _ = k.(net.Conn).Close(); _ = v.(net.Conn).Close(); return true })
		workers.Wait()
		pool.Close()
	})
	return pool, &dropped
}
func TestCredentialPreparationLostCommitSuppressesOutput(t *testing.T) {
	for _, operation := range []string{"start", "replay", "recover", "status", "validate", "load", "metadata", "alarm"} {
		t.Run(operation, func(t *testing.T) {
			f := newOnboardFixture(t)
			idem := uuid.NewString()
			var coordinates CredentialCoordinates
			var start OnboardingStartResult
			custodyRead := operation == "load" || operation == "metadata" || operation == "alarm"
			if custodyRead {
				coordinates = seedPreparedHostToken(t, f)
			} else if operation != "start" {
				var err error
				start, err = f.service.Start(t.Context(), f.owner, OnboardingStartRequest{Mode: "initial"}, idem)
				if err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			marker := "SHOW transaction_isolation"
			if operation == "start" || operation == "validate" {
				marker = "INSERT INTO audit_events"
			}
			pool, dropped := lostCommitPool(ctx, t, f, marker)
			preparation, err := NewCredentialPreparation(pool, f.service.config.Preparation.factory, f.service.config.Preparation.instance)
			if err != nil {
				t.Fatal(err)
			}
			service, err := NewOnboardingService(OnboardingConfig{Enabled: true, Pool: pool, Preparation: preparation, VerifyCandidateAccount: f.service.config.VerifyCandidateAccount})
			if err != nil {
				t.Fatal(err)
			}
			switch operation {
			case "load":
				token, err := service.custody.Load(ctx, coordinates)
				if err == nil || token != nil {
					token.Clear()
					t.Fatal("token escaped an unconfirmed owned commit")
				}
			case "metadata":
				account, expiry, err := service.custody.AccountMetadata(ctx, coordinates)
				if !errors.Is(err, ErrCustodyUnavailable) || account != (AccountIdentity{}) || !expiry.IsZero() {
					t.Fatal("metadata escaped an unconfirmed owned commit")
				}
			case "alarm":
				alarm, err := service.custody.ExpiryAlarm(ctx)
				if !errors.Is(err, ErrCustodyUnavailable) || alarm != nil {
					t.Fatal("alarm escaped an unconfirmed owned commit")
				}
			case "status":
				result, err := service.Status(ctx, f.owner)
				if !errors.Is(err, ErrCustodyUnavailable) || result != (OnboardingStatus{}) {
					t.Fatalf("Status DTO/certificate escaped an unconfirmed owned commit: err=%v pending=%t", err, result.Pending != nil)
				}
			case "validate":
				raw := constructedADEToken(t, time.Now().UTC().Add(time.Hour))
				defer clear(raw)
				upload := constructedOnboardingCMS(t, publicCert(t, start), raw, cmsFixtureOptions{})
				defer clear(upload)
				result, err := service.Validate(ctx, f.owner, start.SessionID, upload, uuid.NewString())
				if !errors.Is(err, ErrCustodyUnavailable) || result != (OnboardingPreview{}) {
					t.Fatalf("Validate preview escaped an unconfirmed owned commit: err=%v", err)
				}
			default:
				var result OnboardingStartResult
				if operation == "recover" {
					result, err = service.Recover(ctx, f.owner)
				} else {
					result, err = service.Start(ctx, f.owner, OnboardingStartRequest{Mode: "initial"}, idem)
				}
				if !errors.Is(err, ErrCustodyUnavailable) || result.CertificatePEM != "" || result.SessionID != "" {
					t.Fatalf("certificate escaped an unconfirmed owned commit: err=%v", err)
				}
			}
			if !dropped.Load() {
				t.Fatal("real committed acknowledgment was not intercepted")
			}
			// The server committed the whole operation. A returned error alone is not a
			// rollback claim; inspect persistence on an independent direct connection.
			if !custodyRead {
				var records, keys int
				if f.h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_ade_onboarding_records),(SELECT count(*) FROM mdm_ade_onboarding_key_custody)`).Scan(&records, &keys) != nil || records != 1 || keys != 1 {
					t.Fatal("lost-ACK fixture did not retain the whole committed Start")
				}
				if operation == "validate" {
					var candidates int
					if f.h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_ade_onboarding_candidates`).Scan(&candidates) != nil || candidates != 1 {
						t.Fatal("lost-ACK fixture did not retain the committed candidate")
					}
				}
			}
		})
	}
}

// Deferred checks must finish waiting before the final freshness sample. The
// advisory key below is a synthetic fixture mutex, not a production lock domain.
func TestCredentialPreparationDeferredWaitBeforeFreshTail(t *testing.T) {
	for _, kind := range []string{"owner", "token"} {
		t.Run(kind, func(t *testing.T) {
			f := newOnboardFixture(t)
			var start OnboardingStartResult
			if kind == "token" {
				start = startInitial(t, f)
			}
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			blocker, err := f.h.MigrationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = blocker.Rollback(ctx) }()
			if _, err = blocker.Exec(ctx, `SELECT pg_advisory_xact_lock(987461)`); err != nil {
				t.Fatal(err)
			}
			if _, err = f.h.MigrationPool().Exec(ctx, `CREATE FUNCTION test_tail_deferred_wait() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type IN ('mdm.ade.onboarding.started','mdm.ade.onboarding.candidate-validated') THEN PERFORM pg_advisory_xact_lock(987461); END IF; RETURN NEW; END $$; CREATE CONSTRAINT TRIGGER test_tail_deferred_wait AFTER INSERT ON audit_events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION test_tail_deferred_wait()`); err != nil {
				t.Fatal(err)
			}
			var cutoff time.Time
			if kind == "owner" {
				if f.h.ApplicationPool().QueryRow(ctx, `UPDATE sessions SET idle_expires_at=clock_timestamp()+interval '2 seconds' WHERE id=$1 RETURNING idle_expires_at`, f.owner.ID).Scan(&cutoff) != nil {
					t.Fatal("owner cutoff unavailable")
				}
			} else {
				if f.h.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()+interval '3 seconds'`).Scan(&cutoff) != nil {
					t.Fatal("token cutoff unavailable")
				}
			}
			before := custodyCount(t, f)
			type outcome struct {
				certificate string
				preview     OnboardingPreview
				err         error
			}
			result := make(chan outcome, 1)
			if kind == "owner" {
				go func() {
					r, e := f.service.Start(ctx, f.owner, OnboardingStartRequest{Mode: "initial"}, uuid.NewString())
					result <- outcome{certificate: r.CertificatePEM, err: e}
				}()
			} else {
				raw := constructedADEToken(t, cutoff.UTC())
				defer clear(raw)
				upload := constructedOnboardingCMS(t, publicCert(t, start), raw, cmsFixtureOptions{})
				defer clear(upload)
				go func() {
					r, e := f.service.Validate(ctx, f.owner, start.SessionID, upload, uuid.NewString())
					result <- outcome{preview: r, err: e}
				}()
			}
			ticker := time.NewTicker(5 * time.Millisecond)
			defer ticker.Stop()
			waitQuery := ""
			for {
				var query string
				var now time.Time
				if err = f.h.AdminPool().QueryRow(ctx, `SELECT COALESCE((SELECT query FROM pg_stat_activity WHERE datname=current_database() AND wait_event='advisory' LIMIT 1),''),clock_timestamp()`).Scan(&query, &now); err != nil {
					t.Fatal(err)
				}
				if query != "" {
					waitQuery = query
				}
				if waitQuery != "" && !now.Before(cutoff) {
					break
				}
				select {
				case <-ctx.Done():
					t.Fatal("actual deferred validation wait was not observed")
				case <-ticker.C:
				}
			}
			if err = blocker.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			got := <-result
			if got.err == nil || got.certificate != "" || got.preview != (OnboardingPreview{}) || custodyCount(t, f) != before {
				t.Fatalf("post-deferred freshness/output refusal failed: kind=%s err=%v certificate=%t preview=%t", kind, got.err, got.certificate != "", got.preview != (OnboardingPreview{}))
			}
			if !strings.Contains(strings.ToUpper(waitQuery), "SET CONSTRAINTS ALL IMMEDIATE") {
				t.Fatalf("deferred wait remained after final freshness checks: %s", waitQuery)
			}
		})
	}
}

type statusCancelTracer struct {
	comparisons atomic.Int32
	cancel      context.CancelFunc
}
type statusCancelContextKey struct{}

func (tracer *statusCancelTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, statusCancelContextKey{}, d.SQL == "SHOW transaction_isolation")
}
func (tracer *statusCancelTracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryEndData) {
	marked, _ := ctx.Value(statusCancelContextKey{}).(bool)
	if marked && d.Err == nil && tracer.comparisons.Add(1) == 2 {
		tracer.cancel()
	}
}
func TestCredentialPreparationStatusCancellationSuppressesOutput(t *testing.T) {
	f := newOnboardFixture(t)
	startInitial(t, f)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	operation, cancelOperation := context.WithCancel(ctx)
	defer cancelOperation()
	tracer := &statusCancelTracer{cancel: cancelOperation}
	config := f.h.ApplicationPool().Config()
	config.MaxConns = 1
	config.MinConns = 0
	config.ConnConfig.Tracer = tracer
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	preparation, err := NewCredentialPreparation(pool, f.service.config.Preparation.factory, f.service.config.Preparation.instance)
	if err != nil {
		t.Fatal(err)
	}
	service, err := NewOnboardingService(OnboardingConfig{Enabled: true, Pool: pool, Preparation: preparation})
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.Status(operation, f.owner)
	if tracer.comparisons.Load() != 2 || operation.Err() == nil {
		t.Fatal("actual post-DTO SQL cancellation boundary was not reached")
	}
	if err == nil || result != (OnboardingStatus{}) {
		t.Fatalf("canceled Status returned tentative DTO/certificate: err=%v pending=%t", err, result.Pending != nil)
	}
}
func TestCredentialPreparationFailedValidationCommitSuppressesPreview(t *testing.T) {
	f := newOnboardFixture(t)
	start := startInitial(t, f)
	if _, err := f.h.MigrationPool().Exec(t.Context(), `CREATE FUNCTION test_validate_commit_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type='mdm.ade.onboarding.candidate-validated' THEN RAISE EXCEPTION 'constructed validation commit refusal'; END IF; RETURN NEW; END $$; CREATE CONSTRAINT TRIGGER test_validate_commit_fail AFTER INSERT ON audit_events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION test_validate_commit_fail()`); err != nil {
		t.Fatal(err)
	}
	raw := constructedADEToken(t, time.Now().UTC().Add(time.Hour))
	defer clear(raw)
	upload := constructedOnboardingCMS(t, publicCert(t, start), raw, cmsFixtureOptions{})
	defer clear(upload)
	before := custodyCount(t, f)
	result, err := f.service.Validate(t.Context(), f.owner, start.SessionID, upload, uuid.NewString())
	if !errors.Is(err, ErrCustodyUnavailable) || result != (OnboardingPreview{}) || custodyCount(t, f) != before {
		t.Fatal("failed validation commit returned tentative preview or partial custody")
	}
}

func TestCredentialPreparationFailedCommitSuppressesCertificate(t *testing.T) {
	f := newOnboardFixture(t)
	if _, err := f.h.MigrationPool().Exec(t.Context(), `CREATE FUNCTION test_start_commit_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type='mdm.ade.onboarding.started' THEN RAISE EXCEPTION 'constructed start commit refusal'; END IF; RETURN NEW; END $$; CREATE CONSTRAINT TRIGGER test_start_commit_fail AFTER INSERT ON audit_events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION test_start_commit_fail()`); err != nil {
		t.Fatal(err)
	}
	result, err := f.service.Start(t.Context(), f.owner, OnboardingStartRequest{Mode: "initial"}, uuid.NewString())
	if !errors.Is(err, ErrCustodyUnavailable) || result.CertificatePEM != "" || result.SessionID != "" || custodyCount(t, f) != 0 {
		t.Fatal("failed owned commit leaked certificate or partial custody")
	}
}
