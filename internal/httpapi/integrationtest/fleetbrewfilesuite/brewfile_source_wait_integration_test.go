package fleetbrewfilesuite

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/brewfile"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
)

func TestSavedBrewfileSourceEditHTTPFreshnessAfterGroupWait(t *testing.T) {
	t.Parallel()
	f := newFleetApplyFixture(t)
	credentials := removalBrowserCredentials(f)
	group := f.consoleGroup("Source wait", f.endpoint())
	service := brewfile.NewService(f.h.ApplicationPool(), f.policy, audit.NewPostgresAppender())
	created, err := service.Create(t.Context(), f.owner, brewfile.CreateInput{Name: "Wait", Source: "brew \"git\"\n", TargetGroup: &brewfile.TargetGroup{GroupID: group, Revision: 1, Priority: 10}})
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := httpapi.MountBrewfileRoutes(router, &httpapi.BrewfileRoutesConfig{Sessions: auth.NewStore(f.h.ApplicationPool()), Service: service, ExpectedOrigin: endpointTestOrigin}); err != nil {
		t.Fatal(err)
	}
	// Bound the lock choreography separately from both all-table snapshots.
	before := sourceEditWitness(f)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	blocker, err := f.h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(context.Background()) }()
	var pid int
	if err := blocker.QueryRow(ctx, `SELECT pg_backend_pid() FROM device_groups WHERE id=$1 FOR UPDATE`, group).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	request := endpointSecretOwnerRequest(http.MethodPut, "/api/v1/brewfiles/"+created.ID, fmt.Sprintf(`{"name":"Wait","source":"brew \"jq\"\n","authoritative":false,"expectedConfigurationRevision":1,"targetGroup":{"groupId":%q,"revision":1,"priority":10}}`, group))
	request.Header.Del("Cookie")
	request.Header.Del("Idempotency-Key")
	addBrowserSessionCredentials(request, credentials.SessionToken, credentials.CSRFToken)
	request = request.WithContext(ctx)
	done := make(chan *httptest.ResponseRecorder, 1)
	// Arm only after the all-table witness and request setup. Their database
	// round trips must not consume the two-second window for entering the wait.
	var expires time.Time
	// Brewfile edits are routine (#1550): the session's absolute lifetime,
	// which a request cannot extend, runs out during the wait.
	if err := f.h.ApplicationPool().QueryRow(ctx, `UPDATE sessions SET idle_expires_at=clock_timestamp()+interval '2 seconds', absolute_expires_at=clock_timestamp()+interval '2 seconds' WHERE id=$1 AND $2::double precision > 0 RETURNING absolute_expires_at`, f.owner.ID, authz.FreshnessWindow.Seconds()).Scan(&expires); err != nil {
		t.Fatal(err)
	}
	go func() { response := httptest.NewRecorder(); router.ServeHTTP(response, request); done <- response }()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var waiting bool
		if err := f.h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, pid).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case response := <-done:
			t.Fatalf("save did not wait: %d %s", response.Code, response.Body.String())
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-ticker.C:
		}
	}
	// The blocked writer must already hold session authority, not acquire it
	// after taking the target lock. A separate revocation cannot pass it.
	authorityProbe, err := f.h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authorityProbe.Exec(ctx, `SET LOCAL lock_timeout='100ms'`); err != nil {
		t.Fatal(err)
	}
	_, err = authorityProbe.Exec(ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, f.owner.ID)
	_ = authorityProbe.Rollback(ctx)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "55P03" {
		t.Fatalf("session authority contention: want lock timeout SQLSTATE 55P03, got %v", err)
	}
	// Wait on the exact database expiry, not a guessed wall-clock margin.
	if _, err := f.h.AdminPool().Exec(ctx, `SELECT pg_sleep(greatest(0,extract(epoch FROM ($1::timestamptz-clock_timestamp())))+0.02)`, expires); err != nil {
		t.Fatal(err)
	}
	if err := blocker.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case response := <-done:
		if response.Code != http.StatusForbidden {
			t.Fatalf("post-wait freshness=%d %s", response.Code, response.Body.String())
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	// Independently confirm the Brewfile row lock was released.
	unlocked, err := f.h.ApplicationPool().BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unlocked.Rollback(context.Background()) }()
	if _, err := unlocked.Exec(ctx, `SELECT id FROM brewfiles WHERE id=$1 FOR UPDATE NOWAIT`, created.ID); err != nil {
		t.Fatal(err)
	}
	if sourceEditWitness(f) != before {
		t.Fatal("post-wait refusal did not roll back mutation/history")
	}
}
