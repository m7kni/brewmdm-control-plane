package mdmcommandsuite

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/remoteops"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func remoteOrderService(ctx context.Context, t *testing.T, h *testdb.Harness) (*remoteops.Service, auth.Session, string) {
	t.Helper()
	var session auth.Session
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT id,user_id FROM sessions`).Scan(&session.ID, &session.UserID); err != nil {
		t.Fatal(err)
	}
	session.Scope = auth.GeneralSession
	config := h.ApplicationPool().Config()
	name := "remote-order-" + uuid.NewString()
	config.ConnConfig.RuntimeParams["application_name"] = name
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return remoteops.NewService(pool, audit.NewPostgresAppender()), session, name
}

func remoteOrderWait(ctx context.Context, t *testing.T, h *testdb.Harness, name string, holder pgx.Tx) {
	t.Helper()
	var holderPID int
	if err := holder.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&holderPID); err != nil {
		t.Fatal(err)
	}
	for {
		var waiting bool
		if err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE application_name=$1 AND $2=ANY(pg_blocking_pids(pid)))`, name, holderPID).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("enqueue never reached held database lock")
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// A request blocked on the real session row must leave the common channel
// and the entire target suffix free for authority-first retirement/profile writers.
func TestMDMRemoteOperationsAuthorityWaitLeavesTargetFree(t *testing.T) {
	t.Parallel()
	_, _, _, h := remoteOperationsRouter(t, "owner")
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	service, session, name := remoteOrderService(ctx, t, h)
	holder, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(ctx) }()
	if _, err := holder.Exec(ctx, `SELECT id FROM sessions WHERE id=$1 FOR UPDATE`, session.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := service.Enqueue(ctx, session, uuid.MustParse("33333333-3333-4333-8333-333333333333"), remoteops.Request{Command: "RestartDevice"}, "authority-order-key-0001")
		done <- err
	}()
	remoteOrderWait(ctx, t, h, name, holder)
	probe, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	probeCtx, probeCancel := context.WithTimeout(ctx, time.Second)
	_, probeErr := mdmboundary.LockTargetMutationScope(probeCtx, probe, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{uuid.MustParse("33333333-3333-4333-8333-333333333333")}})
	probeCancel()
	_ = probe.Rollback(ctx)
	if probeErr != nil {
		t.Fatalf("authority-blocked enqueue retained target/channel locks: %v", probeErr)
	}
	assertRemoteEffects(t, h, 0)
	if err := holder.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	assertRemoteEffects(t, h, 1)
}

// Expiry advances on the actual database clock while the real service is
// blocked. No revocation writer is asked to commit behind held authority rows.
func TestMDMRemoteOperationsExpiryAfterDatabaseWaits(t *testing.T) {
	t.Parallel()
	for _, stage := range []string{"authority", "target", "missing-target", "receipt", "audit", "receipt-insert", "replay", "replay-read"} {
		t.Run(stage, func(t *testing.T) {
			_, _, _, h := remoteOperationsRouter(t, "owner")
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			service, session, name := remoteOrderService(ctx, t, h)
			enrolment := uuid.MustParse("33333333-3333-4333-8333-333333333333")
			key := "remote-expiry-key-0001"
			want := 0
			if stage == "replay" || stage == "replay-read" {
				if _, err := service.Enqueue(ctx, session, enrolment, remoteops.Request{Command: "RestartDevice"}, key); err != nil {
					t.Fatal(err)
				}
				want = 1
			}
			holder, err := h.MigrationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = holder.Rollback(ctx) }()
			switch stage {
			case "authority":
				_, err = holder.Exec(ctx, `SELECT id FROM sessions WHERE id=$1 FOR UPDATE`, session.ID)
			case "target":
				err = mdmboundary.LockDeviceChannel(ctx, holder, "profile-removal-device")
			case "missing-target":
				enrolment = uuid.New()
				_, err = holder.Exec(ctx, `LOCK TABLE mdm_enrolments IN ACCESS EXCLUSIVE MODE`)
			case "replay-read":
				_, err = holder.Exec(ctx, `LOCK TABLE mdm_remote_operation_receipts IN ACCESS EXCLUSIVE MODE`)
			case "receipt", "replay":
				digest := sha256.Sum256([]byte("brewmdm.mdm-remote-operations/v1:" + session.UserID + ":" + key))
				_, err = holder.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.mdm-remote-receipt/v1:"+hex.EncodeToString(digest[:]))
			default:
				table := "audit_events"
				if stage == "receipt-insert" {
					table = "mdm_remote_operation_receipts"
				}
				_, err = h.MigrationPool().Exec(ctx, `CREATE FUNCTION remote_expiry_barrier() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(197190); RETURN NEW; END $$; CREATE TRIGGER remote_expiry_barrier BEFORE INSERT ON `+table+` FOR EACH ROW EXECUTE FUNCTION remote_expiry_barrier()`)
				if err == nil {
					_, err = holder.Exec(ctx, `SELECT pg_advisory_xact_lock(197190)`)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			// Authority holder updates its own row; all other cases set expiry before
			// enqueue owns authority. The expiry itself is never changed during the wait.
			pool := h.ApplicationPool()
			// Routine since #1550: the session's absolute lifetime, which a
			// request cannot extend, runs out during the wait.
			window := authz.FreshnessWindow.Microseconds()
			sql := `UPDATE sessions SET idle_expires_at=clock_timestamp()+interval '2 seconds', absolute_expires_at=clock_timestamp()+interval '2 seconds' WHERE id=$1 AND $2::bigint > 0`
			if stage == "authority" {
				_, err = holder.Exec(ctx, sql, session.ID, window)
			} else {
				_, err = pool.Exec(ctx, sql, session.ID, window)
			}
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				_, err := service.Enqueue(ctx, session, enrolment, remoteops.Request{Command: "RestartDevice"}, key)
				done <- err
			}()
			remoteOrderWait(ctx, t, h, name, holder)
			for {
				var expired bool
				if stage == "authority" {
					err = holder.QueryRow(ctx, `SELECT absolute_expires_at <= clock_timestamp() FROM sessions WHERE id=$1 AND $2::bigint > 0`, session.ID, window).Scan(&expired)
				} else {
					err = pool.QueryRow(ctx, `SELECT absolute_expires_at <= clock_timestamp() FROM sessions WHERE id=$1 AND $2::bigint > 0`, session.ID, window).Scan(&expired)
				}
				if err != nil {
					t.Fatal(err)
				}
				if expired {
					break
				}
				select {
				case <-ctx.Done():
					t.Fatal("database expiry not reached")
				case <-time.After(10 * time.Millisecond):
				}
			}
			if err := holder.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; !errors.Is(err, remoteops.ErrForbidden) {
				t.Fatalf("expired after %s wait: %v", stage, err)
			}
			assertRemoteEffects(t, h, want)
			var outbox int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM outbox_events WHERE topic='audit.event-recorded'`).Scan(&outbox); err != nil || outbox != want {
				t.Fatalf("outbox=%d want=%d err=%v", outbox, want, err)
			}
		})
	}
}

func TestMDMRemoteOperationsMissingTargetAuthorityDisposition(t *testing.T) {
	t.Parallel()
	// Remote operations are routine (#1550): the refused Owner has an ended
	// identity; a day-old proof alone would be admitted.
	for _, authority := range []string{"owner", "admin", "operator", "auditor", "ended-identity"} {
		t.Run(authority, func(t *testing.T) {
			role := authority
			if authority == "ended-identity" {
				role = "owner"
			}
			router, token, csrf, h := remoteOperationsRouter(t, role)
			if authority == "ended-identity" {
				if _, err := h.ApplicationPool().Exec(t.Context(), `UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp()`); err != nil {
					t.Fatal(err)
				}
			}
			request := remoteOperationRequest(token, csrf, `{"command":"RestartDevice"}`, "missing-target-key-0001")
			request.URL.Path = "/api/v1/mdm/enrolments/" + uuid.NewString() + "/remote-operations"
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			want := http.StatusForbidden
			if authority == "owner" || authority == "admin" || authority == "operator" {
				want = http.StatusConflict
			}
			if authority == "ended-identity" {
				want = http.StatusUnauthorized
			}
			if response.Code != want {
				t.Fatalf("missing target with %s authority=%d want=%d: %s", authority, response.Code, want, response.Body.String())
			}
			assertRemoteEffects(t, h, 0)
		})
	}
}
