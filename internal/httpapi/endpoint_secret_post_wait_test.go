package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func TestEndpointSecretFreshWriteExpiresDuringBusinessLockWaitHTTP(t *testing.T) {
	t.Parallel()
	f := newEndpointAuditFixture(t)
	id := f.create(t)
	f.exec(t, `UPDATE sessions SET fresh_at=clock_timestamp()-($1::double precision * interval '1 second')`, (authz.FreshnessWindow - 5*time.Second).Seconds())
	var expires time.Time
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT fresh_at+($1::double precision * interval '1 second') FROM sessions`, authz.FreshnessWindow.Seconds()).Scan(&expires); err != nil {
		t.Fatal(err)
	}
	blocker, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(f.ctx) }()
	if _, err := blocker.Exec(f.ctx, `SELECT id FROM endpoint_secrets WHERE id=$1 FOR UPDATE`, id); err != nil {
		t.Fatal(err)
	}
	var pid int
	if err := blocker.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- f.request(http.MethodPost, "/api/v1/endpoint-secrets/"+id+"/rotate", `{"value":"expired-during-business-wait"}`)
	}()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var blocked bool
		if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)) AND query LIKE '%endpoint_secrets%FOR UPDATE%')`, pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case response := <-done:
			t.Fatalf("write did not wait on business row: %d", response.Code)
		case <-f.ctx.Done():
			t.Fatal(f.ctx.Err())
		case <-ticker.C:
		}
	}
	// Wait for the actual database freshness boundary, not a guessed sleep.
	for {
		var expired bool
		if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT clock_timestamp()>=$1`, expires).Scan(&expired); err != nil {
			t.Fatal(err)
		}
		if expired {
			break
		}
		select {
		case <-f.ctx.Done():
			t.Fatal(f.ctx.Err())
		case <-ticker.C:
		}
	}
	if err := blocker.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case response := <-done:
		if response.Code != http.StatusForbidden || strings.Contains(response.Body.String(), endpointAuditName) {
			t.Fatalf("post-business-wait expired write=%d", response.Code)
		}
	case <-f.ctx.Done():
		t.Fatal(f.ctx.Err())
	}
	var revisions, rotations int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT (SELECT count(*) FROM endpoint_secret_revisions),(SELECT count(*) FROM endpoint_secret_audit_events WHERE action='rotate')`).Scan(&revisions, &rotations); err != nil || revisions != 1 || rotations != 0 {
		t.Fatalf("expired write revisions=%d rotations=%d error=%v", revisions, rotations, err)
	}
}
