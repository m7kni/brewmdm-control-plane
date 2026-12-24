package checkin

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/micromdm/nanomdm/mdm"
)

func TestTokenUpdateRetriesWhenPreimageMoves(t *testing.T) {
	t.Parallel()
	testOwnedPreimageRace(t, false)
}

func TestSetBootstrapTokenRetriesWhenPreimageMoves(t *testing.T) {
	t.Parallel()
	testOwnedPreimageRace(t, true)
}

func TestOwnedTokenRetryBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name     string
		err      error
		attempts int
	}{
		{"permanent", mdmboundary.ErrEscrowUnavailable, 1},
		{"moved", fmt.Errorf("wrapped: %w", errEscrowPreimageMoved), 3},
		{"serialization", &pgconn.PgError{Code: "40001"}, 3},
		{"deadlock", &pgconn.PgError{Code: "40P01"}, 3},
		{"other postgres", &pgconn.PgError{Code: "23505"}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			got := retryOwnedTokenWrite(context.Background(), func() error { calls++; return tc.err })
			if calls != tc.attempts || !errors.Is(got, tc.err) {
				t.Fatalf("calls=%d error=%v", calls, got)
			}
			if tc.name == "moved" && !errors.Is(got, mdmboundary.ErrEscrowUnavailable) {
				t.Fatal("lost escrow error identity")
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	calls := 0
	_ = retryOwnedTokenWrite(ctx, func() error { calls++; return errEscrowPreimageMoved })
	if calls != 1 {
		t.Fatalf("cancelled context: calls=%d", calls)
	}
}

// Exercise whole owned operations: each injected competing writer takes the real
// channel lock and commits after preparation, before the owned transaction locks.
// Counting read-only preparation transactions observes whole attempts without a
// production hook. The two-move control proves the third attempt can commit.
func TestOwnedTokenServiceRetryLimits(t *testing.T) {
	t.Parallel()
	for _, bootstrap := range []bool{false, true} {
		kind := "token"
		if bootstrap {
			kind = "bootstrap"
		}
		for _, losses := range []int{2, 3} {
			t.Run(fmt.Sprintf("%s/moves-%d", kind, losses), func(t *testing.T) {
				g := newOwnedCheckinGraph(t)
				f := g.f
				seedOwnedRetry(t, f, bootstrap)
				attempts, moves := 0, 0
				const prep = "begin isolation level read committed read only"
				const lock = "SELECT pg_advisory_xact_lock(hashtextextended($1,0))"
				var onPrep, onLock func(context.Context)
				onPrep = func(context.Context) {
					attempts++
					f.queries.arm(lock, onLock)
				}
				onLock = func(ctx context.Context) {
					if moves < losses {
						tx, err := f.h.ApplicationPool().Begin(ctx)
						if err != nil {
							t.Fatal(err)
						}
						defer func() { _ = tx.Rollback(context.Background()) }()
						if err = mdmboundary.LockDeviceChannel(ctx, tx, f.channel); err != nil {
							t.Fatal(err)
						}
						if _, err = tx.Exec(ctx, `UPDATE mdm_devices SET updated_at=clock_timestamp() WHERE device_channel_id=$1`, f.channel); err != nil {
							t.Fatal(err)
						}
						if err = tx.Commit(ctx); err != nil {
							t.Fatal(err)
						}
						moves++
					}
					f.queries.arm(prep, onPrep)
				}
				f.queries.arm(prep, onPrep)
				err := callOwnedRetry(g, bootstrap)
				if attempts != 3 || moves != losses {
					t.Fatalf("attempts=%d moves=%d, want 3/%d", attempts, moves, losses)
				}
				if losses == 3 {
					if !errors.Is(err, mdmboundary.ErrEscrowUnavailable) || !errors.Is(err, errEscrowPreimageMoved) {
						t.Fatalf("exhausted error: %v", err)
					}
				} else if err != nil {
					t.Fatalf("third attempt: %v", err)
				}
				assertOwnedRetryWrite(t, f, bootstrap, losses == 2)
			})
		}
		t.Run(kind+"/revoked-signer", func(t *testing.T) {
			g := newOwnedCheckinGraph(t)
			f := g.f
			seedOwnedRetry(t, f, bootstrap)
			digest := sha256.Sum256(f.cert.Raw)
			if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_scep_identities SET revoked_at=clock_timestamp() WHERE certificate_sha256=$1`, digest[:]); err != nil {
				t.Fatal(err)
			}
			attempts := 0
			const prep = "begin isolation level read committed read only"
			var count func(context.Context)
			count = func(context.Context) { attempts++; f.queries.arm(prep, count) }
			f.queries.arm(prep, count)
			err := callOwnedRetry(g, bootstrap)
			if !errors.Is(err, ErrUnauthenticated) || attempts != 1 {
				t.Fatalf("refusal=%v attempts=%d", err, attempts)
			}
			assertOwnedRetryWrite(t, f, bootstrap, false)
		})
	}
}

func seedOwnedRetry(t *testing.T, f *escrowFixture, bootstrap bool) {
	t.Helper()
	seed := NewPostgresService(f.h.ApplicationPool(), nil)
	seed.RequireIssuedIdentity()
	if err := seed.AuthenticateWithCertificate(f.ctx, f.cert, &mdm.Authenticate{Enrollment: mdm.Enrollment{UDID: f.channel}}); err != nil {
		t.Fatal(err)
	}
	if bootstrap {
		f.enrol(t)
	}
}

func callOwnedRetry(g *ownedCheckinGraph, bootstrap bool) error {
	f := g.f
	if bootstrap {
		return g.service.SetBootstrapTokenWithCertificate(f.ctx, f.cert, &mdm.SetBootstrapToken{Enrollment: mdm.Enrollment{UDID: f.channel}, BootstrapToken: mdm.BootstrapToken{BootstrapToken: []byte("synthetic-bootstrap")}})
	}
	return g.service.TokenUpdateWithCertificate(f.ctx, f.cert, f.update())
}

func assertOwnedRetryWrite(t *testing.T, f *escrowFixture, bootstrap, want bool) {
	t.Helper()
	var found bool
	var err error
	if bootstrap {
		err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_device_escrow WHERE device_channel_id=$1 AND token_kind='bootstrap')`, f.channel).Scan(&found)
	} else {
		err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolments WHERE device_channel_id=$1 AND enabled AND token_hex='010203')`, f.channel).Scan(&found)
	}
	if err != nil || found != want {
		t.Fatalf("write found=%v want=%v err=%v", found, want, err)
	}
	if !bootstrap {
		err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_device_escrow WHERE device_channel_id=$1 AND token_kind='unlock')`, f.channel).Scan(&found)
		if err != nil || found != want {
			t.Fatalf("unlock escrow found=%v want=%v err=%v", found, want, err)
		}
	}
}

func testOwnedPreimageRace(t *testing.T, bootstrap bool) {
	t.Helper()
	g := newOwnedCheckinGraph(t)
	f := g.f
	seed := NewPostgresService(f.h.ApplicationPool(), nil)
	seed.RequireIssuedIdentity()
	if err := seed.AuthenticateWithCertificate(f.ctx, f.cert, &mdm.Authenticate{Enrollment: mdm.Enrollment{UDID: f.channel}}); err != nil {
		t.Fatal(err)
	}
	if bootstrap {
		f.enrol(t)
	}
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	if err = mdmboundary.LockDeviceChannel(f.ctx, tx, f.channel); err != nil {
		t.Fatal(err)
	}
	var blocker int
	if err = tx.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&blocker); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		if bootstrap {
			done <- g.service.SetBootstrapTokenWithCertificate(f.ctx, f.cert, &mdm.SetBootstrapToken{Enrollment: mdm.Enrollment{UDID: f.channel}, BootstrapToken: mdm.BootstrapToken{BootstrapToken: []byte("synthetic-bootstrap")}})
			return
		}
		done <- g.service.TokenUpdateWithCertificate(f.ctx, f.cert, f.update())
	}()
	awaitLockState(f.ctx, t, "owned checkin blocked by channel lock", nil, func(ctx context.Context) (bool, error) {
		var blocked bool
		err := f.h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, blocker).Scan(&blocked)
		return blocked, err
	})
	if _, err = tx.Exec(f.ctx, `UPDATE mdm_devices SET updated_at=clock_timestamp() WHERE device_channel_id=$1`, f.channel); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if err = <-done; err != nil {
		t.Fatalf("checkin after moved preimage: %v", err)
	}
	var ok bool
	if bootstrap {
		err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_device_escrow WHERE device_channel_id=$1 AND token_kind='bootstrap')`, f.channel).Scan(&ok)
	} else {
		err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM mdm_enrolments WHERE device_channel_id=$1 AND enabled AND token_hex='010203')`, f.channel).Scan(&ok)
	}
	if err != nil || !ok {
		t.Fatalf("write missing: ok=%v err=%v", ok, err)
	}
}
