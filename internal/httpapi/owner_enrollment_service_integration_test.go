package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentrecord"
)

func TestOwnerEnrollmentServiceAuthorizesFreshOIDCOwnerForBothDecisions(t *testing.T) {
	t.Parallel()
	for _, role := range []string{"owner", "admin"} {
		t.Run(role, func(t *testing.T) {
			harness := startLedgerSchemaHarness(t)
			ctx := context.Background()
			session, _, _ := seedOwnerEnrollmentOIDCSession(ctx, t, harness, role)
			service := NewOwnerEnrollmentService(harness.ApplicationPool(), audit.NewPostgresAppender())

			for index, decision := range []string{"approved", "rejected"} {
				code := []string{"89ABCDEF", "89ABCDE0"}[index]
				claimID := seedProofVerifiedOwnerEnrollmentClaim(ctx, t, harness, code)
				projection, err := service.Lookup(ctx, session, ownerEnrollmentLocator(code))
				if err != nil || projection.ClaimID != claimID || projection.Status != "proof_verified" {
					t.Fatalf("Lookup() fresh OIDC %s = %#v, %v; want target proof_verified claim %s", role, projection, err, claimID)
				}
				receipt, err := service.Decide(ctx, session, OwnerEnrollmentDecision{
					ClaimID:            claimID,
					Decision:           decision,
					IdempotencyDigest:  endpoint.IdempotencyDigest([]byte("oidc-owner-" + decision)),
					RequestFingerprint: endpoint.RequestFingerprint([]byte("oidc-owner-" + decision + "-request")),
				})
				if err != nil {
					t.Fatalf("Decide(%s) fresh OIDC %s error = %v", decision, role, err)
				}
				if receipt.ClaimID != claimID || receipt.Decision != decision {
					t.Fatalf("Decide(%s) receipt = %#v, want claim %s status %s", decision, receipt, claimID, decision)
				}
			}
		})
	}
}

func TestOwnerEnrollmentServiceRefusesIneligibleOIDCStepUpBranches(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		role   string
		mutate func(context.Context, *testing.T, *testdb.Harness, auth.Session, uuid.UUID, uuid.UUID)
	}{
		{
			// Enrolment approval is routine (#1550): an SSO Owner's sign-in age
			// alone no longer refuses it; an idled-out session does.
			name: "idled-out session",
			role: "owner",
			mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, session auth.Session, _, _ uuid.UUID) {
				if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET fresh_at = clock_timestamp() - make_interval(secs => $2), idle_expires_at = clock_timestamp() - interval '1 second' WHERE id = $1`, session.ID, int64(authz.FreshnessWindow/time.Second)); err != nil {
					t.Fatalf("idled-out OIDC session: %v", err)
				}
			},
		},
		{name: "operator", role: "operator"},
		{
			name: "disabled exact identity",
			role: "owner",
			mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, _ auth.Session, identityID, _ uuid.UUID) {
				if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE oidc_identities SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = $1`, identityID); err != nil {
					t.Fatalf("disable exact OIDC identity: %v", err)
				}
			},
		},
		{
			name: "disabled connection",
			role: "owner",
			mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, _ auth.Session, _, connectionID uuid.UUID) {
				if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE oidc_connections SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = $1`, connectionID); err != nil {
					t.Fatalf("disable OIDC connection: %v", err)
				}
			},
		},
		{
			name: "unbound magic-link-shaped session even when user has active OIDC identity",
			role: "owner",
			mutate: func(ctx context.Context, t *testing.T, harness *testdb.Harness, session auth.Session, _, _ uuid.UUID) {
				if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET oidc_identity_id = NULL WHERE id = $1`, session.ID); err != nil {
					t.Fatalf("remove exact OIDC session provenance: %v", err)
				}
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			harness := startLedgerSchemaHarness(t)
			ctx := context.Background()
			session, identityID, connectionID := seedOwnerEnrollmentOIDCSession(ctx, t, harness, test.role)
			if test.mutate != nil {
				test.mutate(ctx, t, harness, session, identityID, connectionID)
			}
			service := NewOwnerEnrollmentService(harness.ApplicationPool(), audit.NewPostgresAppender())
			if err := service.AuthorizeOwner(ctx, session); !errors.Is(err, ErrOwnerEnrollmentForbidden) {
				t.Fatalf("AuthorizeOwner() error = %v, want forbidden", err)
			}
		})
	}
}

func TestEnrollmentClaimQueueUsesDeviceApproveAuthorityAndProjectsNoSecrets(t *testing.T) {
	t.Parallel()
	harness := startLedgerSchemaHarness(t)
	ctx := context.Background()
	owner, _ := seedOwnerEnrollmentSession(ctx, t, harness, "owner")
	admin, _ := seedOwnerEnrollmentSession(ctx, t, harness, "admin")
	claimA := seedProofVerifiedOwnerEnrollmentClaim(ctx, t, harness, "0123ABCD")
	claimB := seedProofVerifiedOwnerEnrollmentClaim(ctx, t, harness, "0123ABCE")
	claimC := seedProofVerifiedOwnerEnrollmentClaim(ctx, t, harness, "0123ABCF")
	service := NewEnrollmentClaimQueueService(harness.ApplicationPool(), 2)

	first, err := service.ListEnrollmentClaims(ctx, owner, "")
	if err != nil || len(first.Items) != 2 || first.NextCursor == nil {
		t.Fatalf("ListEnrollmentClaims() first page = %#v, %v", first, err)
	}
	seen := map[string]bool{}
	for _, item := range first.Items {
		seen[item.ClaimID] = true
		if item.State != "proof-verified" || item.KeyFingerprint == "" || item.ProposedDeviceName == "" || item.ExpiresAt.IsZero() || item.CreatedAt.IsZero() {
			t.Fatalf("queue item projection = %#v", item)
		}
		encoded, err := json.Marshal(item)
		if err != nil {
			t.Fatal(err)
		}
		for _, forbidden := range []string{"secret", "locator", "publicKey", "reservedDevice", "credential"} {
			if bytes.Contains(bytes.ToLower(encoded), []byte(forbidden)) {
				t.Fatalf("queue projection exposed %q: %s", forbidden, encoded)
			}
		}
	}
	second, err := service.ListEnrollmentClaims(ctx, owner, *first.NextCursor)
	if err != nil || len(second.Items) != 1 || second.NextCursor != nil {
		t.Fatalf("ListEnrollmentClaims() second page = %#v, %v", second, err)
	}
	seen[second.Items[0].ClaimID] = true
	for _, id := range []string{claimA, claimB, claimC} {
		if !seen[id] {
			t.Fatalf("queue page omitted claim %s: %#v", id, seen)
		}
	}
	if page, err := service.ListEnrollmentClaims(ctx, admin, ""); err != nil || len(page.Items) == 0 {
		t.Fatalf("admin queue = %+v, error = %v", page, err)
	}
	operator, _ := seedOwnerEnrollmentSession(ctx, t, harness, "operator")
	if _, err := service.ListEnrollmentClaims(ctx, operator, ""); !errors.Is(err, ErrEnrollmentClaimQueueForbidden) {
		t.Fatalf("operator queue error = %v, want forbidden", err)
	}
}

func TestEnrollmentClaimQueueQueryUsesStableKeysetCursor(t *testing.T) {
	t.Parallel()
	harness := startLedgerSchemaHarness(t)
	ctx := context.Background()
	owner, _ := seedOwnerEnrollmentSession(ctx, t, harness, "owner")
	older := seedProofVerifiedOwnerEnrollmentClaim(ctx, t, harness, "0123ABCD")
	newer := seedProofVerifiedOwnerEnrollmentClaim(ctx, t, harness, "0123ABCE")
	for _, update := range []struct {
		id     string
		offset string
	}{{older, "-3 hours"}, {newer, "-2 hours"}} {
		if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_enrollment_claims SET created_at = clock_timestamp() + $2::interval, expires_at = clock_timestamp() + interval '1 day' WHERE id = $1`, update.id, update.offset); err != nil {
			t.Fatalf("set claim timestamps: %v", err)
		}
	}
	service := NewEnrollmentClaimQueueService(harness.ApplicationPool(), 1)
	query := EnrollmentClaimQueueQuery{Sort: "createdAt", Direction: "desc"}
	first, err := service.ListEnrollmentClaimsQuery(ctx, owner, query)
	if err != nil || len(first.Items) != 1 || first.Items[0].ClaimID != newer || first.NextCursor == nil {
		t.Fatalf("first query page = %#v, %v", first, err)
	}
	inserted := seedProofVerifiedOwnerEnrollmentClaim(ctx, t, harness, "0123ABCF")
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE device_enrollment_claims SET created_at = clock_timestamp() - interval '1 hour', expires_at = clock_timestamp() + interval '1 day' WHERE id = $1`, inserted); err != nil {
		t.Fatalf("insert newer claim: %v", err)
	}
	query.Cursor = *first.NextCursor
	second, err := service.ListEnrollmentClaimsQuery(ctx, owner, query)
	if err != nil || len(second.Items) != 1 || second.Items[0].ClaimID != older || second.NextCursor != nil {
		t.Fatalf("second query page = %#v, %v", second, err)
	}
}

func TestOwnerEnrollmentServiceRefusesSessionWithoutProviderIdentity(t *testing.T) {
	harness := startLedgerSchemaHarness(t)
	ctx := context.Background()
	session, _ := seedOwnerEnrollmentSession(ctx, t, harness, "owner")
	service := NewOwnerEnrollmentService(harness.ApplicationPool(), audit.NewPostgresAppender())
	if err := service.AuthorizeOwner(ctx, session); err != nil {
		t.Fatalf("AuthorizeOwner() before the change = %v", err)
	}

	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET oidc_identity_id = NULL WHERE id = $1`, session.ID); err != nil {
		t.Fatalf("remove session identity: %v", err)
	}
	if err := service.AuthorizeOwner(ctx, session); !errors.Is(err, ErrOwnerEnrollmentForbidden) {
		t.Fatalf("AuthorizeOwner() unbound session error = %v, want forbidden", err)
	}
}

func TestOwnerEnrollmentServiceRefusesRevokedSession(t *testing.T) {
	harness := startLedgerSchemaHarness(t)
	ctx := context.Background()
	session, _ := seedOwnerEnrollmentSession(ctx, t, harness, "owner")
	service := NewOwnerEnrollmentService(harness.ApplicationPool(), audit.NewPostgresAppender())
	if err := service.AuthorizeOwner(ctx, session); err != nil {
		t.Fatalf("AuthorizeOwner() before the change = %v", err)
	}

	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET revoked_at = clock_timestamp() WHERE id = $1`, session.ID); err != nil {
		t.Fatalf("revoke session: %v", err)
	}
	if err := service.AuthorizeOwner(ctx, session); !errors.Is(err, ErrOwnerEnrollmentForbidden) {
		t.Fatalf("AuthorizeOwner() revoked session error = %v, want forbidden", err)
	}
}

func TestOwnerEnrollmentServiceLookupRevalidatesOwnerAuthority(t *testing.T) {
	t.Parallel()
	harness := startLedgerSchemaHarness(t)
	ctx := context.Background()
	session, identityID := seedOwnerEnrollmentSession(ctx, t, harness, "owner")
	locatorCode := "0123ABCD"
	claimID := seedProofVerifiedOwnerEnrollmentClaim(ctx, t, harness, locatorCode)
	service := NewOwnerEnrollmentService(harness.ApplicationPool(), audit.NewPostgresAppender())

	if err := service.AuthorizeOwner(ctx, session); err != nil {
		t.Fatalf("AuthorizeOwner() error = %v", err)
	}
	projection, err := service.Lookup(ctx, session, ownerEnrollmentLocator(locatorCode))
	if err != nil {
		t.Fatalf("Lookup() error = %v", err)
	}
	if projection.ClaimID != claimID || projection.Status != "proof_verified" {
		t.Fatalf("Lookup() projection = %#v, want claim %q proof_verified", projection, claimID)
	}

	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE oidc_identities SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = $1`, identityID); err != nil {
		t.Fatalf("disable active owner identity: %v", err)
	}
	if _, err := service.Lookup(ctx, session, ownerEnrollmentLocator(locatorCode)); !errors.Is(err, ErrOwnerEnrollmentForbidden) {
		t.Fatalf("Lookup() after the identity ended error = %v, want owner forbidden", err)
	}

	for _, crossing := range []bool{false, true} {
		name := "claim wait stays valid"
		code := "89ABCDEF"
		if crossing {
			name = "claim wait crosses session idle expiry"
			code = "89ABCDE0"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			session, identityID := seedOwnerEnrollmentSession(ctx, t, harness, "owner")
			claimID := seedProofVerifiedOwnerEnrollmentClaim(ctx, t, harness, code)

			// One connection identifies the actual production Lookup backend, not
			// a goroutine-start signal or a substitute authorization query.
			config := harness.ApplicationPool().Config()
			config.MaxConns = 1
			lookupPool, err := pgxpool.NewWithConfig(ctx, config)
			if err != nil {
				t.Fatalf("open Lookup pool: %v", err)
			}
			defer func() {
				cancel()
				lookupPool.Close()
			}()
			var lookupPID int32
			if err := lookupPool.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&lookupPID); err != nil {
				t.Fatalf("identify Lookup backend: %v", err)
			}
			lookupService := NewOwnerEnrollmentService(lookupPool, audit.NewPostgresAppender())

			holder, err := harness.ApplicationPool().Begin(ctx)
			if err != nil {
				t.Fatalf("begin claim holder: %v", err)
			}
			defer func() { _ = holder.Rollback(ctx) }()
			var holderPID int32
			if err := holder.QueryRow(ctx, `SELECT pg_backend_pid() FROM device_enrollment_claims WHERE id = $1 FOR UPDATE`, claimID).Scan(&holderPID); err != nil {
				t.Fatalf("lock only the target claim: %v", err)
			}

			// Set the deadline before Lookup starts. No authority or claim row is
			// changed while it waits: only PostgreSQL wall time crosses expiry.
			var idleExpiry time.Time
			if err := harness.ApplicationPool().QueryRow(ctx, `UPDATE sessions SET idle_expires_at = clock_timestamp() + interval '5 seconds' WHERE id = $1 RETURNING idle_expires_at`, session.ID).Scan(&idleExpiry); err != nil {
				t.Fatalf("set initially valid session deadline: %v", err)
			}
			if err := lookupService.AuthorizeOwner(ctx, session); err != nil {
				t.Fatalf("initial exact Owner authorization: %v", err)
			}
			type lookupResult struct {
				projection endpoint.ClaimProjection
				err        error
			}
			result := make(chan lookupResult, 1)
			go func() {
				projection, err := lookupService.Lookup(ctx, session, ownerEnrollmentLocator(code))
				result <- lookupResult{projection: projection, err: err}
			}()

			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			observe := func() (time.Time, bool) {
				t.Helper()
				var now time.Time
				var waitingOnLock bool
				var query string
				var blockers []int32
				// The wait is read from the lock manager (an ungranted pg_locks entry plus
				// pg_blocking_pids), never from pg_stat_activity.wait_event_type. That column
				// is cleared each time the waiting backend's latch is set (the one second
				// deadlock_timeout check, a ProcSignal from another session, a CPU-starved
				// wake-up) and set again on re-sleep, so a single read can see no wait event
				// while the backend is still queued on the same unchanged claim.
				if err := harness.AdminPool().QueryRow(ctx, `SELECT clock_timestamp(), EXISTS (SELECT 1 FROM pg_locks WHERE pid = a.pid AND NOT granted), pg_blocking_pids(a.pid), a.query FROM pg_stat_activity a WHERE a.pid = $1`, lookupPID).Scan(&now, &waitingOnLock, &blockers, &query); err != nil {
					t.Fatalf("observe actual Lookup backend: %v", err)
				}
				blockedByHolder := false
				for _, pid := range blockers {
					blockedByHolder = blockedByHolder || pid == holderPID
				}
				return now, waitingOnLock && blockedByHolder && strings.Contains(query, "LockProofVerifiedClaimProjection") && strings.Contains(query, "FOR UPDATE")
			}
			waitTick := func() {
				t.Helper()
				select {
				case got := <-result:
					t.Fatalf("Lookup finished before observed claim wait/release: error=%v projection=%#v", got.err, got.projection)
				case <-ctx.Done():
					t.Fatalf("claim wait observation deadline: %v", ctx.Err())
				case <-ticker.C:
				}
			}
			var observedAt time.Time
			for {
				now, blocked := observe()
				if blocked {
					observedAt = now
					break
				}
				waitTick()
			}
			if !observedAt.Before(idleExpiry) {
				t.Fatalf("intended wait not observed while Owner valid: DB now=%s idle expiry=%s", observedAt.Format(time.RFC3339Nano), idleExpiry.Format(time.RFC3339Nano))
			}
			t.Logf("observed production Lookup claim FOR UPDATE wait: backend=%d blocker=%d DB now=%s idle expiry=%s initially valid=true", lookupPID, holderPID, observedAt.Format(time.RFC3339Nano), idleExpiry.Format(time.RFC3339Nano))

			releaseAt := observedAt
			if crossing {
				// Wake the blocked backend's latch throughout the crossing wait, so the
				// transient "no wait event" reads that load and the deadlock_timeout check
				// produce happen here on every run instead of only on a loaded host. The
				// backend must stay queued on the unchanged claim through all of them.
				disturbCtx, stopDisturb := context.WithCancel(ctx)
				disturbed := make(chan struct{})
				go func() {
					defer close(disturbed)
					// A bounded burst (50 signals, 20 ms apart, covering the one second
					// deadlock_timeout), because each signal makes PostgreSQL log the
					// backend's memory contexts.
					for range 50 {
						if disturbCtx.Err() != nil {
							return
						}
						_, _ = harness.AdminPool().Exec(disturbCtx, `SELECT pg_log_backend_memory_contexts($1)`, lookupPID)
						select {
						case <-disturbCtx.Done():
						case <-time.After(20 * time.Millisecond):
						}
					}
				}()
				defer func() {
					stopDisturb()
					<-disturbed
				}()
				for {
					waitTick()
					now, blocked := observe()
					if !blocked {
						t.Fatal("Lookup stopped waiting on the unchanged claim before release")
					}
					if !now.Before(idleExpiry) {
						releaseAt = now
						break
					}
				}
			}
			var unchanged bool
			if err := harness.AdminPool().QueryRow(ctx, `SELECT
    s.idle_expires_at = $2 AND s.absolute_expires_at > clock_timestamp()
    AND s.fresh_at > clock_timestamp() - make_interval(secs => $3)
    AND s.scope = 'general' AND s.revoked_at IS NULL
    AND a.role = 'owner' AND u.state = 'active'
    AND i.id = $4 AND i.state = 'active'
    AND claim.status = 'proof_verified' AND claim.expires_at > clock_timestamp()
FROM sessions s JOIN users u ON u.id = s.user_id JOIN access_assignments a ON a.user_id=u.id
JOIN oidc_identities i ON i.id = s.oidc_identity_id AND i.user_id = u.id
JOIN device_enrollment_claims claim ON claim.id = $5
WHERE s.id = $1`, session.ID, idleExpiry, int64(authz.FreshnessWindow/time.Second), identityID, claimID).Scan(&unchanged); err != nil || !unchanged {
				t.Fatalf("authority/deadline/claim changed while held: unchanged=%t error=%v", unchanged, err)
			}
			if err := holder.Rollback(ctx); err != nil {
				t.Fatalf("release unchanged claim: %v", err)
			}
			t.Logf("released unchanged claim: backend=%d blocker=%d DB observed before release=%s idle expiry=%s crossed=%t other authority and claim valid=true", lookupPID, holderPID, releaseAt.Format(time.RFC3339Nano), idleExpiry.Format(time.RFC3339Nano), crossing)
			select {
			case got := <-result:
				if crossing {
					if !errors.Is(got.err, ErrOwnerEnrollmentForbidden) || !reflect.DeepEqual(got.projection, endpoint.ClaimProjection{}) {
						t.Fatalf("Lookup() after observed claim wait crossed session expiry: error=%v projection=%#v, want owner forbidden and zero projection", got.err, got.projection)
					}
				} else {
					if got.err != nil || got.projection.ClaimID != claimID || got.projection.Status != "proof_verified" {
						t.Fatalf("noncrossing Lookup() = %#v, %v; want target proof_verified claim", got.projection, got.err)
					}
					var completedAt time.Time
					if err := harness.AdminPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&completedAt); err != nil || !completedAt.Before(idleExpiry) {
						t.Fatalf("control did not complete before session expiry: DB now=%s error=%v", completedAt.Format(time.RFC3339Nano), err)
					}
					t.Logf("noncrossing control returned target proof_verified projection: DB now=%s idle expiry=%s", completedAt.Format(time.RFC3339Nano), idleExpiry.Format(time.RFC3339Nano))
				}
			case <-ctx.Done():
				t.Fatalf("Lookup result deadline after claim release: %v", ctx.Err())
			}
		})
	}
}

func TestOwnerEnrollmentServiceLookupRevalidatesOwnerBeforeClassifyingInput(t *testing.T) {
	t.Parallel()
	harness := startLedgerSchemaHarness(t)
	ctx := context.Background()
	session, identityID := seedOwnerEnrollmentSession(ctx, t, harness, "owner")
	service := NewOwnerEnrollmentService(harness.ApplicationPool(), audit.NewPostgresAppender())

	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE oidc_identities SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = $1`, identityID); err != nil {
		t.Fatalf("disable active owner identity: %v", err)
	}
	if _, err := service.Lookup(ctx, session, nil); !errors.Is(err, ErrOwnerEnrollmentForbidden) {
		t.Fatalf("Lookup() invalid locator after the identity ended error = %v, want owner forbidden", err)
	}
}

func TestOwnerEnrollmentServiceClassifiesOwnerLookupFailures(t *testing.T) {
	t.Parallel()
	harness := startLedgerSchemaHarness(t)
	ctx := context.Background()
	service := NewOwnerEnrollmentService(harness.ApplicationPool(), audit.NewPostgresAppender())

	t.Run("operator is forbidden", func(t *testing.T) {
		session, _ := seedOwnerEnrollmentSession(ctx, t, harness, "operator")
		if err := service.AuthorizeOwner(ctx, session); !errors.Is(err, ErrOwnerEnrollmentForbidden) {
			t.Fatalf("AuthorizeOwner() error = %v, want owner forbidden", err)
		}
	})
	t.Run("absent claim is not found", func(t *testing.T) {
		session, _ := seedOwnerEnrollmentSession(ctx, t, harness, "owner")
		if _, err := service.Lookup(ctx, session, ownerEnrollmentLocator("ABCDEFGH")); !errors.Is(err, ErrOwnerEnrollmentNotFound) {
			t.Fatalf("Lookup() absent error = %v, want not found", err)
		}
	})
	t.Run("cancelled storage is not not found", func(t *testing.T) {
		session, _ := seedOwnerEnrollmentSession(ctx, t, harness, "owner")
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := service.Lookup(cancelled, session, ownerEnrollmentLocator("ABCDEFGH")); err == nil || errors.Is(err, ErrOwnerEnrollmentNotFound) || errors.Is(err, ErrOwnerEnrollmentForbidden) {
			t.Fatalf("Lookup() cancelled error = %v, want distinct dependency failure", err)
		}
	})
}

func TestOwnerEnrollmentServiceAuthorizeOwnerRevalidatesGeneralSession(t *testing.T) {
	t.Parallel()
	harness := startLedgerSchemaHarness(t)
	ctx := context.Background()
	session, _ := seedOwnerEnrollmentSession(ctx, t, harness, "owner")
	service := NewOwnerEnrollmentService(harness.ApplicationPool(), audit.NewPostgresAppender())

	if err := service.AuthorizeOwner(ctx, session); err != nil {
		t.Fatalf("initial AuthorizeOwner() error = %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE sessions SET revoked_at = clock_timestamp() WHERE id = $1`, session.ID); err != nil {
		t.Fatalf("revoke general session: %v", err)
	}
	if err := service.AuthorizeOwner(ctx, session); !errors.Is(err, ErrOwnerEnrollmentForbidden) {
		t.Fatalf("AuthorizeOwner() after session revocation error = %v, want forbidden", err)
	}
}

func TestOwnerEnrollmentServiceUnavailablePoolIsDependencyFailure(t *testing.T) {
	t.Parallel()
	service := NewOwnerEnrollmentService(nil, audit.NewPostgresAppender())
	session := auth.Session{ID: uuid.NewString(), UserID: uuid.NewString(), Scope: authz.GeneralSession}

	if err := service.AuthorizeOwner(context.Background(), session); err == nil || errors.Is(err, ErrOwnerEnrollmentForbidden) || errors.Is(err, ErrOwnerEnrollmentNotFound) || errors.Is(err, ErrOwnerEnrollmentInvalidState) {
		t.Fatalf("AuthorizeOwner() unavailable pool error = %v, want distinct dependency failure", err)
	}
}

func TestOwnerEnrollmentServiceDecideRevalidatesAndPreservesReplay(t *testing.T) {
	t.Parallel()
	harness := startLedgerSchemaHarness(t)
	ctx := context.Background()
	service := NewOwnerEnrollmentService(harness.ApplicationPool(), audit.NewPostgresAppender())
	session, identityID := seedOwnerEnrollmentSession(ctx, t, harness, "owner")
	claimID := seedProofVerifiedOwnerEnrollmentClaim(ctx, t, harness, "1234ABCD")
	decision := OwnerEnrollmentDecision{ClaimID: claimID, Decision: "approved", IdempotencyDigest: endpoint.IdempotencyDigest([]byte("owner-replay")), RequestFingerprint: endpoint.RequestFingerprint([]byte("owner-approve"))}

	issued, err := service.Decide(ctx, session, decision)
	if err != nil {
		t.Fatalf("Decide() issue error = %v", err)
	}
	replayed, err := service.Decide(ctx, session, decision)
	if err != nil {
		t.Fatalf("Decide() exact replay error = %v", err)
	}
	if replayed != issued {
		t.Fatalf("Decide() replay receipt = %#v, want %#v", replayed, issued)
	}
	changed := decision
	changed.RequestFingerprint = endpoint.RequestFingerprint([]byte("owner-changed"))
	if _, err := service.Decide(ctx, session, changed); !errors.Is(err, ErrOwnerEnrollmentInvalidState) {
		t.Fatalf("Decide() mismatch error = %v, want invalid state", err)
	}
	rejectedClaim := seedProofVerifiedOwnerEnrollmentClaim(ctx, t, harness, "1345ABCD")
	rejection := OwnerEnrollmentDecision{ClaimID: rejectedClaim, Decision: "rejected", IdempotencyDigest: endpoint.IdempotencyDigest([]byte("owner-reject-replay")), RequestFingerprint: endpoint.RequestFingerprint([]byte("owner-reject"))}
	rejected, err := service.Decide(ctx, session, rejection)
	if err != nil {
		t.Fatalf("Decide() reject error = %v", err)
	}
	rejectedReplay, err := service.Decide(ctx, session, rejection)
	if err != nil || rejectedReplay != rejected {
		t.Fatalf("Decide() reject replay receipt=%#v error=%v, want %#v / nil", rejectedReplay, err, rejected)
	}

	claimAfterRevocation := seedProofVerifiedOwnerEnrollmentClaim(ctx, t, harness, "2345ABCD")
	if _, err := harness.ApplicationPool().Exec(ctx, `UPDATE oidc_identities SET state = 'disabled', disabled_at = clock_timestamp() WHERE id = $1`, identityID); err != nil {
		t.Fatalf("disable Owner identity: %v", err)
	}
	if _, err := service.Decide(ctx, session, OwnerEnrollmentDecision{ClaimID: claimAfterRevocation, Decision: "rejected", IdempotencyDigest: endpoint.IdempotencyDigest([]byte("owner-revoked")), RequestFingerprint: endpoint.RequestFingerprint([]byte("owner-rejected"))}); !errors.Is(err, ErrOwnerEnrollmentForbidden) {
		t.Fatalf("Decide() after the identity ended error = %v, want forbidden", err)
	}
	var status string
	var approvals int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT status, (SELECT count(*) FROM device_enrollment_approvals WHERE claim_id = $1) FROM device_enrollment_claims WHERE id = $1`, claimAfterRevocation).Scan(&status, &approvals); err != nil {
		t.Fatalf("read rejected authority claim: %v", err)
	}
	if status != "proof_verified" || approvals != 0 {
		t.Fatalf("failed authority mutated claim status=%q approvals=%d, want proof_verified/0", status, approvals)
	}
}

func TestOwnerEnrollmentServiceDecideClassifiesAbsentClaim(t *testing.T) {
	t.Parallel()
	harness := startLedgerSchemaHarness(t)
	ctx := context.Background()
	service := NewOwnerEnrollmentService(harness.ApplicationPool(), audit.NewPostgresAppender())
	session, _ := seedOwnerEnrollmentSession(ctx, t, harness, "owner")
	decision := OwnerEnrollmentDecision{
		ClaimID:            uuid.NewString(),
		Decision:           "approved",
		IdempotencyDigest:  endpoint.IdempotencyDigest([]byte("owner-absent")),
		RequestFingerprint: endpoint.RequestFingerprint([]byte("owner-absent-request")),
	}

	if _, err := service.Decide(ctx, session, decision); !errors.Is(err, ErrOwnerEnrollmentNotFound) {
		t.Fatalf("Decide() absent claim error = %v, want not found", err)
	}
}

func TestOwnerEnrollmentServiceDecideClassifiesInvalidClaimState(t *testing.T) {
	t.Parallel()
	harness := startLedgerSchemaHarness(t)
	ctx := context.Background()
	service := NewOwnerEnrollmentService(harness.ApplicationPool(), audit.NewPostgresAppender())
	session, _ := seedOwnerEnrollmentSession(ctx, t, harness, "owner")
	claimID := seedProofVerifiedOwnerEnrollmentClaim(ctx, t, harness, "3456ABCD")
	issued := OwnerEnrollmentDecision{
		ClaimID:            claimID,
		Decision:           "approved",
		IdempotencyDigest:  endpoint.IdempotencyDigest([]byte("owner-issued")),
		RequestFingerprint: endpoint.RequestFingerprint([]byte("owner-issued-request")),
	}
	if _, err := service.Decide(ctx, session, issued); err != nil {
		t.Fatalf("Decide() issue error = %v", err)
	}
	second := issued
	second.IdempotencyDigest = endpoint.IdempotencyDigest([]byte("owner-second-key"))

	if _, err := service.Decide(ctx, session, second); !errors.Is(err, ErrOwnerEnrollmentInvalidState) {
		t.Fatalf("Decide() invalid claim state error = %v, want invalid state", err)
	}
}

func TestOwnerEnrollmentServiceDecidePreservesDependencyFailure(t *testing.T) {
	t.Parallel()
	harness := startLedgerSchemaHarness(t)
	ctx := context.Background()
	dependencyFailure := errors.New("injected Owner enrollment audit failure")
	service := NewOwnerEnrollmentService(harness.ApplicationPool(), failingOwnerEnrollmentAppender{err: dependencyFailure})
	session, _ := seedOwnerEnrollmentSession(ctx, t, harness, "owner")
	claimID := seedProofVerifiedOwnerEnrollmentClaim(ctx, t, harness, "4567ABCD")
	decision := OwnerEnrollmentDecision{
		ClaimID:            claimID,
		Decision:           "rejected",
		IdempotencyDigest:  endpoint.IdempotencyDigest([]byte("owner-dependency")),
		RequestFingerprint: endpoint.RequestFingerprint([]byte("owner-dependency-request")),
	}

	if _, err := service.Decide(ctx, session, decision); err == nil || errors.Is(err, ErrOwnerEnrollmentForbidden) || errors.Is(err, ErrOwnerEnrollmentNotFound) || errors.Is(err, ErrOwnerEnrollmentInvalidState) {
		t.Fatalf("Decide() dependency error = %v, want distinct dependency failure", err)
	}
	var status string
	var approvals int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT status, (SELECT count(*) FROM device_enrollment_approvals WHERE claim_id = $1) FROM device_enrollment_claims WHERE id = $1`, claimID).Scan(&status, &approvals); err != nil {
		t.Fatalf("read dependency-failed claim: %v", err)
	}
	if status != "proof_verified" || approvals != 0 {
		t.Fatalf("dependency failure mutated claim status=%q approvals=%d, want proof_verified/0", status, approvals)
	}
}

type failingOwnerEnrollmentAppender struct{ err error }

func (appender failingOwnerEnrollmentAppender) Append(context.Context, audit.Transaction, audit.Entry) error {
	return appender.err
}

func ownerEnrollmentLocator(code string) endpoint.LocatorDigest {
	digest := sha256.Sum256([]byte(code))
	return endpoint.LocatorDigest(digest[:])
}

var (
	ownerEnrollmentSchemaOnce   sync.Once
	ownerEnrollmentSchemaSource appschema.Source
	ownerEnrollmentSchemaErr    error
)

// startOwnerEnrollmentHarness returns a harness holding the Owner enrollment
// fragments, on its own clone of the binary's template.
func startOwnerEnrollmentHarness(t *testing.T) *testdb.Harness {
	t.Helper()
	ownerEnrollmentSchemaOnce.Do(func() {
		files := fstest.MapFS{}
		for _, name := range []string{"000000000000_common.sql", "000000000010_crypto.sql", "000000000020_auth.sql", "000000000030_audit_outbox.sql", "000000000040_endpoint_device.sql", "000000000041_device_revocation.sql", "000000000070_oidc.sql", "000000000142_nonproduction_oidc_seed.sql", "000000000169_enrollment_completion_refusal.sql", "000000000991_auth_sign_in_summary.sql"} {
			content, err := os.ReadFile("../../db/schema/" + name) // #nosec G304 -- static test-owned schema fragments.
			if err != nil {
				ownerEnrollmentSchemaErr = fmt.Errorf("read schema fragment %s: %w", name, err)
				return
			}
			files[name] = &fstest.MapFile{Data: content}
		}
		ownerEnrollmentSchemaSource, ownerEnrollmentSchemaErr = appschema.Build(files)
		if ownerEnrollmentSchemaErr != nil {
			ownerEnrollmentSchemaErr = fmt.Errorf("build schema: %w", ownerEnrollmentSchemaErr)
		}
	})
	if ownerEnrollmentSchemaErr != nil {
		t.Fatal(ownerEnrollmentSchemaErr)
	}
	return testdb.StartWithSchema(t, ownerEnrollmentSchemaSource)
}

// seedOwnerEnrollmentSession signs in a new user and returns the identity that
// proved the session.
func seedOwnerEnrollmentSession(ctx context.Context, t *testing.T, harness *testdb.Harness, role string) (auth.Session, uuid.UUID) {
	t.Helper()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	tokenDigest, csrfDigest := sha256.Sum256([]byte("owner-enrollment-token-"+sessionID)), sha256.Sum256([]byte("owner-enrollment-csrf-"+sessionID))
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatalf("seed owner enrollment user: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions (id, user_id, scope, token_digest, csrf_digest, fresh_at, created_at, last_seen_at, idle_expires_at, absolute_expires_at) VALUES ($1, $2, 'general', $3, $4, clock_timestamp(), clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour', clock_timestamp() + interval '1 hour')`, sessionID, userID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatalf("seed owner enrollment session: %v", err)
	}
	identityID := testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return auth.Session{ID: sessionID, UserID: userID, Scope: authz.GeneralSession}, identityID
}

func seedOwnerEnrollmentOIDCSession(ctx context.Context, t *testing.T, harness *testdb.Harness, role string) (auth.Session, uuid.UUID, uuid.UUID) {
	t.Helper()
	userID := uuid.New()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatalf("seed OIDC enrollment user: %v", err)
	}
	identityID := testdb.EnsureIdentity(ctx, t, harness.ApplicationPool(), userID)
	var connectionID uuid.UUID
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT connection_id FROM oidc_identities WHERE id = $1`, identityID).Scan(&connectionID); err != nil {
		t.Fatalf("read OIDC enrollment connection: %v", err)
	}
	tx, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatalf("begin OIDC enrollment session mint: %v", err)
	}
	minted, err := auth.MintOIDCGeneralSessionV1(ctx, tx, userID, identityID, rand.Reader)
	if err != nil {
		_ = tx.Rollback(ctx)
		t.Fatalf("mint OIDC enrollment session: %v", err)
	}
	clear(minted.Credentials.SessionToken)
	clear(minted.Credentials.CSRFToken)
	if err := tx.Commit(ctx); err != nil {
		t.Fatalf("commit OIDC enrollment session: %v", err)
	}
	return minted.Session, identityID, connectionID
}

func seedProofVerifiedOwnerEnrollmentClaim(ctx context.Context, t *testing.T, harness *testdb.Harness, locatorCode string) string {
	t.Helper()
	claimID := uuid.NewString()
	locator := sha256.Sum256([]byte(locatorCode))
	keyFingerprint := sha256.Sum256([]byte("owner-enrollment-public-key"))
	if _, err := harness.ApplicationPool().Exec(ctx, `
		INSERT INTO device_enrollment_claims (
			id, reserved_device_id, reserved_key_id, secret_digest, locator_digest,
			public_key, key_fingerprint, proposed_name, proposed_placement, endpoint_update_variant, device_identity_custody, status,
			key_possession_verified_at, created_at, expires_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7, 'Build Mac', 'engineering', 'test', $8, 'proof_verified', clock_timestamp(), clock_timestamp(), clock_timestamp() + interval '1 hour')`,
		claimID, uuid.NewString(), uuid.NewString(), []byte("owner-enrollment-secret"), locator[:], []byte("owner-enrollment-public-key"), keyFingerprint[:], enrollmentrecord.DeviceEnrollmentRecordV1DeviceIdentityCustody); err != nil {
		t.Fatalf("seed proof verified enrollment claim: %v", err)
	}
	return claimID
}
