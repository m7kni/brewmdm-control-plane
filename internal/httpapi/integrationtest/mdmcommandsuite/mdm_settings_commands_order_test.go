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

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/settings"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func settingsNamedService(ctx context.Context, t *testing.T, h *testdb.Harness) (*settings.Service, auth.Session, string) {
	t.Helper()
	var session auth.Session
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT id,user_id FROM sessions`).Scan(&session.ID, &session.UserID); err != nil {
		t.Fatal(err)
	}
	session.Scope = auth.GeneralSession
	config := h.ApplicationPool().Config()
	name := "settings-order-" + uuid.NewString()
	config.ConnConfig.RuntimeParams["application_name"] = name
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return settings.NewService(pool, audit.NewPostgresAppender()), session, name
}

func settingsNamedRouter(t *testing.T, h *testdb.Harness, service *settings.Service) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	if err := httpapi.MountMDMSettingsCommandsRoutes(router, httpapi.MDMSettingsCommandsRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
		t.Fatal(err)
	}
	return router
}

func TestMDMSettingsCommandsExpiryAfterDatabaseWaits(t *testing.T) {
	t.Parallel()
	for _, stage := range []string{"authority", "target", "missing-target", "receipt", "audit", "receipt-insert", "replay-target", "replay-receipt", "replay-read", "replay-read-changed"} {
		t.Run(stage, func(t *testing.T) {
			_, token, csrf, h := settingsCommandsRouter(t)
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			service, session, name := settingsNamedService(ctx, t, h)
			router := settingsNamedRouter(t, h, service)
			key := "settings-expiry-key-0001"
			want := 0
			if stage == "replay-target" || stage == "replay-receipt" || stage == "replay-read" || stage == "replay-read-changed" {
				response := settingsSend(router, token, csrf, settingsTestBody, key)
				if response.Code != 202 {
					t.Fatalf("seed=%d %s", response.Code, response.Body.String())
				}
				want = 1
			}
			holder, err := h.MigrationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = holder.Rollback(ctx) }()
			body := settingsTestBody
			if stage == "replay-read-changed" {
				body = `{"command":"Settings","item":"DataRoaming","enabled":true}`
			}
			request := settingsCommandRequest(token, csrf, body, key).WithContext(ctx)
			switch stage {
			case "authority":
				_, err = holder.Exec(ctx, `SELECT id FROM users WHERE id=$1 FOR UPDATE`, session.UserID)
			case "target", "replay-target":
				err = mdmboundary.LockDeviceChannel(ctx, holder, "settings-device")
			case "missing-target":
				request.URL.Path = "/api/v1/mdm/enrolments/" + uuid.NewString() + "/settings-commands"
				_, err = holder.Exec(ctx, `LOCK TABLE mdm_enrolments IN ACCESS EXCLUSIVE MODE`)
			case "receipt", "replay-receipt":
				digest := sha256.Sum256([]byte("brewmdm.mdm-settings-commands/v1:" + session.UserID + ":" + key))
				_, err = holder.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "brewmdm.mdm-settings-receipt/v1:"+hex.EncodeToString(digest[:]))
			case "replay-read", "replay-read-changed":
				_, err = holder.Exec(ctx, `LOCK TABLE mdm_settings_command_receipts IN ACCESS EXCLUSIVE MODE`)
			default:
				table := "audit_events"
				if stage == "receipt-insert" {
					table = "mdm_settings_command_receipts"
				}
				_, err = h.MigrationPool().Exec(ctx, `CREATE FUNCTION settings_expiry_barrier() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(1931027); RETURN NEW; END $$; CREATE TRIGGER settings_expiry_barrier BEFORE INSERT ON `+table+` FOR EACH ROW EXECUTE FUNCTION settings_expiry_barrier()`)
				if err == nil {
					_, err = holder.Exec(ctx, `SELECT pg_advisory_xact_lock(1931027)`)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			// Routine since #1550: the session's absolute lifetime, which a
			// request cannot extend, runs out during the wait.
			window := authz.FreshnessWindow.Microseconds()
			sql := `UPDATE sessions SET idle_expires_at=clock_timestamp()+interval '2 seconds', absolute_expires_at=clock_timestamp()+interval '2 seconds' WHERE id=$1 AND $2::bigint > 0`
			_, err = h.ApplicationPool().Exec(ctx, sql, session.ID, window)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() { response := httptest.NewRecorder(); router.ServeHTTP(response, request); done <- response }()
			remoteOrderWait(ctx, t, h, name, holder)
			// Target/receipt waiters already retain authority; do not attempt a
			// credential/session mutation behind those locks to manufacture expiry.
			for {
				var expired bool
				if stage == "authority" {
					err = holder.QueryRow(ctx, `SELECT absolute_expires_at <= clock_timestamp() FROM sessions WHERE id=$1 AND $2::bigint > 0`, session.ID, window).Scan(&expired)
				} else {
					err = h.ApplicationPool().QueryRow(ctx, `SELECT absolute_expires_at <= clock_timestamp() FROM sessions WHERE id=$1 AND $2::bigint > 0`, session.ID, window).Scan(&expired)
				}
				if err != nil {
					t.Fatal(err)
				}
				if expired {
					break
				}
				select {
				case <-ctx.Done():
					t.Fatal(ctx.Err())
				case <-time.After(10 * time.Millisecond):
				}
			}
			if err = holder.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			response := <-done
			if response.Code != 403 {
				t.Fatalf("expired after %s wait=%d %s", stage, response.Code, response.Body.String())
			}
			assertSettingsEffects(t, h, want)
		})
	}
}

func TestMDMSettingsCommandsAuthorityWaitLeavesTargetFree(t *testing.T) {
	t.Parallel()
	_, token, csrf, h := settingsCommandsRouter(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	service, session, name := settingsNamedService(ctx, t, h)
	router := settingsNamedRouter(t, h, service)
	holder, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(ctx) }()
	if _, err = holder.Exec(ctx, `SELECT id FROM users WHERE id=$1 FOR UPDATE`, session.UserID); err != nil {
		t.Fatal(err)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		r := httptest.NewRecorder()
		router.ServeHTTP(r, settingsCommandRequest(token, csrf, settingsTestBody, "settings-authority-key-0001").WithContext(ctx))
		done <- r
	}()
	remoteOrderWait(ctx, t, h, name, holder)
	probe, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	probeCtx, probeCancel := context.WithTimeout(ctx, time.Second)
	_, probeErr := mdmboundary.LockTargetMutationScope(probeCtx, probe, mdmboundary.TargetMutationPlan{EnrolmentIDs: []uuid.UUID{uuid.MustParse(settingsTestEnrolment)}})
	probeCancel()
	_ = probe.Rollback(ctx)
	if probeErr != nil {
		t.Fatalf("authority-blocked request retained target: %v", probeErr)
	}
	// Committed revocation wins before authority acquisition, without target locks.
	if _, err = holder.Exec(ctx, `UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE user_id=$1`, session.UserID); err != nil {
		t.Fatal(err)
	}
	if err = holder.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	response := <-done
	if response.Code != 403 {
		t.Fatalf("committed revocation after authority wait=%d %s", response.Code, response.Body.String())
	}
	assertSettingsEffects(t, h, 0)
}

func TestMDMSettingsCommandsMissingTargetAndStorageDisposition(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := settingsCommandsRouter(t)
	service, session, _ := settingsNamedService(t.Context(), t, h)
	off := false
	request := settings.Request{Command: "Settings", Item: "DataRoaming", Enabled: &off}
	missing := uuid.New()
	_, err := service.Enqueue(t.Context(), session, missing, request, "settings-missing-key-0001")
	if !errors.Is(err, settings.ErrNotFound) {
		t.Fatalf("typed missing=%v", err)
	}
	for _, tc := range []struct {
		sql  string
		want int
	}{
		{"", 409},
		{`UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day'; UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp()`, 401},
		{`UPDATE oidc_identities SET state='active',disabled_at=NULL; UPDATE sessions SET fresh_at=clock_timestamp(); UPDATE access_assignments SET role='auditor'`, 403},
	} {
		if tc.sql != "" {
			if _, err = h.MigrationPool().Exec(t.Context(), tc.sql); err != nil {
				t.Fatal(err)
			}
		}
		r := settingsCommandRequest(token, csrf, settingsTestBody, "missing-http-"+uuid.NewString())
		r.URL.Path = "/api/v1/mdm/enrolments/" + missing.String() + "/settings-commands"
		response := httptest.NewRecorder()
		router.ServeHTTP(response, r)
		if response.Code != tc.want {
			t.Fatalf("missing status=%d want=%d %s", response.Code, tc.want, response.Body.String())
		}
	}
	if _, err = h.MigrationPool().Exec(t.Context(), `UPDATE access_assignments SET role='owner'`); err != nil {
		t.Fatal(err)
	}
	holder, err := h.MigrationPool().Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(t.Context()) }()
	if _, err = holder.Exec(t.Context(), `LOCK TABLE mdm_enrolments IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 150*time.Millisecond)
	defer cancel()
	_, err = service.Enqueue(ctx, session, missing, request, "settings-cancel-key-0001")
	if err == nil || errors.Is(err, settings.ErrNotFound) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("non-missing scope cause lost: %v", err)
	}
	if err = holder.Rollback(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err = h.MigrationPool().Exec(t.Context(), `REVOKE SELECT ON mdm_enrolments FROM brewmdm_app`); err != nil {
		t.Fatal(err)
	}
	_, err = service.Enqueue(t.Context(), session, missing, request, "settings-storage-key-0001")
	var storageErr *pgconn.PgError
	if !errors.As(err, &storageErr) || storageErr.Code != "42501" || errors.Is(err, settings.ErrNotFound) {
		t.Fatalf("target storage cause lost: %v", err)
	}
	assertSettingsEffects(t, h, 0)
}
