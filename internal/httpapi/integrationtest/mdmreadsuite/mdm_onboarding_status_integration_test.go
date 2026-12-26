package mdmreadsuite

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

// These requests cross the mounted HTTP boundary with the real application-role
// database and browser-session store. No auth/service stub can satisfy them.
func TestMDMPushOnboardingStatusMountedPostgres(t *testing.T) {
	t.Parallel()
	h := startLedgerSchemaHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	session, _ := seedOwnerEnrollmentSession(ctx, t, h, "owner")
	f := newPushStatusHTTP(ctx, t, h, session)
	f.check(ctx, t, "missing", 200, "", false)
	seedPushStatusPending(ctx, t, h)
	f.check(ctx, t, "pending", 200, "", true)
	// Complete through the real repository transaction. The coordinate points
	// at structurally valid but deliberately unusable ciphertext. Metadata must
	// neither open it nor claim that it works.
	seedPushStatusBrokenMaterial(ctx, t, h)
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	repo, err := onboarding.NewPostgresRepository(tx)
	if err != nil {
		t.Fatal(err)
	}
	pending, err := repo.LookupPending(ctx)
	if err != nil {
		t.Fatal(err)
	}
	expiry := time.Date(2099, 1, 2, 3, 4, 5, 0, time.UTC)
	err = repo.Complete(ctx, pending.ID, onboarding.CertificateFacts{Topic: pushStatusTopic, ExpiresAt: expiry}, pushStatusHint, func(context.Context) (onboarding.Coordinate, error) {
		return onboarding.Coordinate{Reference: "postgres:mdm-push-custody:33333333-3333-4333-8333-333333333333", VersionLocator: "2"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_instance_credentials (credential_kind,secret_reference,secret_version_locator,account_hint) VALUES ('apps-and-books-token','test/decoy','test/decoy','Not the push hint')`); err != nil {
		t.Fatal(err)
	}
	f.check(ctx, t, "active-broken-material", 200, "active", false)
	seedPushStatusPending(ctx, t, h)
	f.check(ctx, t, "active-pending", 200, "active", true)
	if _, err = h.ApplicationPool().Exec(ctx, `UPDATE mdm_instance_credentials SET expires_at='2020-01-02T03:04:05Z' WHERE credential_kind='push-certificate'`); err != nil {
		t.Fatal(err)
	}
	f.check(ctx, t, "expired-pending", 200, "expired", true)
	for _, bad := range []struct{ name, sql string }{
		{"empty-topic", `push_topic=''`}, {"non-push-topic", `push_topic='not-push'`}, {"infinite-expiry", `expires_at='infinity'`}, {"negative-infinite-expiry", `expires_at='-infinity'`}, {"zero-expiry", `expires_at='0001-01-01T00:00:00Z'`}, {"invalid-hint", `account_hint=E'bad\nhint'`},
	} {
		if _, err = h.ApplicationPool().Exec(ctx, `UPDATE mdm_instance_credentials SET push_topic=$1,expires_at='2099-01-02T03:04:05Z',account_hint=$2 WHERE credential_kind='push-certificate'`, pushStatusTopic, pushStatusHint); err != nil {
			t.Fatal(err)
		}
		if _, err = h.ApplicationPool().Exec(ctx, `UPDATE mdm_instance_credentials SET `+bad.sql+` WHERE credential_kind='push-certificate'`); err != nil {
			t.Fatal(err)
		}
		f.check(ctx, t, bad.name, 503, "", false)
	}
	// A missing relation is an actual projection dependency error, not absence.
	if _, err = h.MigrationPool().Exec(ctx, `ALTER TABLE mdm_push_onboarding_sessions RENAME TO status_test_unavailable`); err != nil {
		t.Fatal(err)
	}
	f.check(ctx, t, "sql-unavailable", 503, "", false)
	if f.edges.calls.Load() != 0 {
		t.Fatal("status reached material/signer/HTTP edge")
	}
}

func TestMDMPushOnboardingStatusAuthorityPostgres(t *testing.T) {
	t.Parallel()
	h := startLedgerSchemaHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	session, identity, connection := seedOwnerEnrollmentOIDCSession(ctx, t, h, "owner")
	f := newPushStatusHTTP(ctx, t, h, session)
	seedPushStatusCurrent(ctx, t, h)
	f.check(ctx, t, "owner", 200, "active", false)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	// The cookie store refuses a disabled user and a session its identity
	// provider no longer proves; the service refuses a role that is not Owner.
	for _, m := range []struct {
		name, sql string
		args      []any
		want      int
	}{
		// Push custody is routine since owner decision P4 (#1550): an Owner whose
		// proof has aged past the window still reads the status.
		{"stale", `UPDATE sessions SET fresh_at=clock_timestamp()-($1 * interval '1 second') WHERE id=$2`, []any{authz.FreshnessWindow.Seconds(), session.ID}, 200},
		{"demoted", `UPDATE access_assignments SET role='operator' WHERE user_id=$1`, []any{session.UserID}, 403},
		{"disabled-user", `UPDATE users SET state='disabled' WHERE id=$1`, []any{session.UserID}, 401},
		{"disabled-identity", `UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE id=$1`, []any{identity}, 401},
		{"disabled-connection", `UPDATE oidc_connections SET state='disabled',disabled_at=clock_timestamp() WHERE id=$1`, []any{connection}, 401},
		{"missing-provenance", `UPDATE sessions SET oidc_identity_id=NULL WHERE id=$1`, []any{session.ID}, 401},
	} {
		exec(m.sql, m.args...)
		status := ""
		if m.want == 200 {
			status = "active"
		}
		f.check(ctx, t, m.name, m.want, status, false)
		exec(`WITH person AS (UPDATE users SET state='active' WHERE id=$1 RETURNING id)
			UPDATE access_assignments SET role='owner' FROM person WHERE user_id=person.id`, session.UserID)
		exec(`UPDATE oidc_identities SET state='active',disabled_at=NULL WHERE id=$1`, identity)
		exec(`UPDATE oidc_connections SET state='active',disabled_at=NULL WHERE id=$1`, connection)
		exec(`UPDATE sessions SET fresh_at=clock_timestamp(),oidc_identity_id=$1 WHERE id=$2`, identity, session.ID)
	}
	f.check(ctx, t, "restored", 200, "active", false)
	exec(`UPDATE sessions SET idle_expires_at=clock_timestamp()-interval '1 second' WHERE id=$1`, session.ID)
	f.check(ctx, t, "expired-cookie", 401, "", false)
	exec(`UPDATE sessions SET idle_expires_at=absolute_expires_at WHERE id=$1`, session.ID)
	// Cookie authentication correctly refuses an already revoked/expired session;
	// these 401 controls are NOT the same-transaction wait proof below.
	exec(`UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, session.ID)
	f.check(ctx, t, "revoked-cookie", 401, "", false)
	if f.edges.calls.Load() != 0 {
		t.Fatal("authority refusal reached private edge")
	}
}

// The initial Owner time sample precedes row-lock waits. A route-capable
// implementation without its final DB-time recheck returns 200 in BOTH cases.
func TestMDMPushOnboardingStatusWaitExpiryPostgres(t *testing.T) {
	t.Parallel()
	for _, wait := range []string{"authority", "projection"} {
		t.Run(wait, func(t *testing.T) {
			h := startLedgerSchemaHarness(t)
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			session, _ := seedOwnerEnrollmentSession(ctx, t, h, "owner")
			f := newPushStatusHTTP(ctx, t, h, session)
			seedPushStatusCurrent(ctx, t, h)
			f.check(ctx, t, "wait-"+wait+"-control", 200, "active", false)
			blocker, err := h.MigrationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer blocker.Rollback(ctx) //nolint:errcheck
			var blockerPID int
			if err = blocker.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&blockerPID); err != nil {
				t.Fatal(err)
			}
			expectedSQL := "SELECT id FROM users WHERE id=$1 FOR UPDATE"
			if wait == "authority" {
				_, err = blocker.Exec(ctx, `SELECT id FROM users WHERE id=$1 FOR UPDATE`, session.UserID)
			} else {
				_, err = blocker.Exec(ctx, `LOCK TABLE mdm_instance_credentials IN ACCESS EXCLUSIVE MODE`)
				expectedSQL = "ReadMDMPushOnboardingStatus"
			}
			if err != nil {
				t.Fatal(err)
			}
			// Push custody is routine since owner decision P4 (#1550), so the
			// boundary crossed during the wait is the session's own expiry: move
			// it (and the idle expiry it bounds) three seconds out.
			var boundary time.Time
			if err = h.ApplicationPool().QueryRow(ctx, `UPDATE sessions SET absolute_expires_at=clock_timestamp()+interval '3 seconds',idle_expires_at=clock_timestamp()+interval '3 seconds' WHERE id=$1 RETURNING absolute_expires_at`, session.ID).Scan(&boundary); err != nil {
				t.Fatal(err)
			}
			done := make(chan pushStatusResponse, 1)
			go func() { done <- f.get(ctx) }()
			ticker := time.NewTicker(10 * time.Millisecond)
			defer ticker.Stop()
			var backend int
			for backend == 0 {
				if err = h.AdminPool().QueryRow(ctx, `SELECT COALESCE((SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND usename='brewmdm_app' AND state='active' AND wait_event_type='Lock' AND $1=ANY(pg_blocking_pids(pid)) AND position($2 in query)>0),0)`, blockerPID, expectedSQL).Scan(&backend); err != nil {
					t.Fatal(err)
				}
				if backend == 0 {
					select {
					case <-ctx.Done():
						t.Fatal("did not observe target backend SQL blocked on real PG lock")
					case <-ticker.C:
					}
				}
			}
			if wait == "projection" {
				var authoritiesLocked int
				if err = h.AdminPool().QueryRow(ctx, `SELECT count(DISTINCT relation) FROM pg_locks WHERE pid=$1 AND granted AND mode='RowShareLock' AND relation IN ('sessions'::regclass,'users'::regclass)`, backend).Scan(&authoritiesLocked); err != nil || authoritiesLocked != 2 {
					t.Fatalf("projection did not retain authority locks: %d %v", authoritiesLocked, err)
				}
			}
			var observed time.Time
			for {
				if err = h.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&observed); err != nil {
					t.Fatal(err)
				}
				if !observed.Before(boundary) {
					break
				}
				select {
				case <-ctx.Done():
					t.Fatal("DB boundary not reached")
				case <-ticker.C:
				}
			}
			t.Logf("observed %s SQL lock backend=%d blocker=%d; proof boundary=%s DB time=%s", wait, backend, blockerPID, boundary.UTC().Format(time.RFC3339Nano), observed.UTC().Format(time.RFC3339Nano))
			if err = blocker.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			select {
			case response := <-done:
				capturePushStatus(t, "wait-"+wait+"-expired", response, map[string]any{"boundary": boundary.UTC(), "observedDatabaseTime": observed.UTC(), "expectedStatus": 403, "wait": wait})
				if response.err != nil {
					t.Fatal(response.err)
				}
				if response.code != 403 {
					t.Fatalf("post-%s-wait status=%d want 403, body=%s", wait, response.code, response.body)
				}
				assertPushStatusFailure(t, response, 403)
			case <-ctx.Done():
				t.Fatal("request did not finish after lock release")
			}
			if f.edges.calls.Load() != 0 {
				t.Fatal("wait path reached private edge")
			}
		})
	}
}

// A disabling mutation which wins authority locks is observed; revocation
// which loses to an authorised read is ordered after its transaction commits.
func TestMDMPushOnboardingStatusAuthorityOrderingPostgres(t *testing.T) {
	t.Parallel()
	for _, schedule := range []string{"disable-wins", "revoke-after-read"} {
		t.Run(schedule, func(t *testing.T) {
			h := startLedgerSchemaHarness(t)
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			session, identity := seedOwnerEnrollmentSession(ctx, t, h, "owner")
			f := newPushStatusHTTP(ctx, t, h, session)
			seedPushStatusCurrent(ctx, t, h)
			f.check(ctx, t, schedule+"-control", 200, "active", false)
			blocker, err := h.MigrationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer blocker.Rollback(ctx) //nolint:errcheck
			var blockerPID int
			if err = blocker.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&blockerPID); err != nil {
				t.Fatal(err)
			}
			expectedSQL := "SELECT id FROM users WHERE id=$1 FOR UPDATE"
			if schedule == "disable-wins" {
				// The authority read locks the user and reads the identity after it.
				if _, err = blocker.Exec(ctx, `SELECT id FROM users WHERE id=$1 FOR UPDATE`, session.UserID); err == nil {
					_, err = blocker.Exec(ctx, `UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp() WHERE id=$1`, identity)
				}
			} else {
				_, err = blocker.Exec(ctx, `LOCK TABLE mdm_instance_credentials IN ACCESS EXCLUSIVE MODE`)
				expectedSQL = "ReadMDMPushOnboardingStatus"
			}
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan pushStatusResponse, 1)
			go func() { done <- f.get(ctx) }()
			backend := awaitPushStatusBlock(ctx, t, h, blockerPID, expectedSQL)
			if schedule == "disable-wins" {
				if err = blocker.Commit(ctx); err != nil {
					t.Fatal(err)
				}
				select {
				case r := <-done:
					if r.err != nil || r.code != 403 {
						t.Fatalf("disable-wins code=%d err=%v body=%s", r.code, r.err, r.body)
					}
					assertPushStatusFailure(t, r, 403)
					capturePushStatus(t, schedule, r, map[string]any{"expectedStatus": 403, "metadataDisclosure": false})
				case <-ctx.Done():
					t.Fatal("disable-wins request did not finish")
				}
				return
			}
			revoker, err := h.MigrationPool().Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer revoker.Rollback(ctx) //nolint:errcheck
			revoked := make(chan error, 1)
			go func() {
				_, err := revoker.Exec(ctx, `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`, session.ID)
				revoked <- err
			}()
			awaitPushStatusBlock(ctx, t, h, backend, "UPDATE sessions SET revoked_at")
			if err = blocker.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			select {
			case r := <-done:
				if r.err != nil || r.code != 200 || !bytes.Contains(r.body, []byte(pushStatusTopic)) || r.header.Get("Cache-Control") != "no-store" {
					t.Fatalf("read winning revocation order code=%d err=%v body=%s", r.code, r.err, r.body)
				}
				capturePushStatus(t, schedule, r, map[string]any{"expectedStatus": 200, "topic": pushStatusTopic, "revocationOrderedAfterOwnerCommit": true})
			case <-ctx.Done():
				t.Fatal("read ahead of revocation did not finish")
			}
			select {
			case err = <-revoked:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal("revocation did not finish")
			}
			if err = revoker.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			f.check(ctx, t, "revoked-after-winning-read", 401, "", false)
		})
	}
}

func awaitPushStatusBlock(ctx context.Context, t *testing.T, h *testdb.Harness, blocker int, statement string) int {
	t.Helper()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		var backend int
		if err := h.AdminPool().QueryRow(ctx, `SELECT COALESCE((SELECT pid FROM pg_stat_activity WHERE datname=current_database() AND state='active' AND wait_event_type='Lock' AND $1=ANY(pg_blocking_pids(pid)) AND position($2 in query)>0),0)`, blocker, statement).Scan(&backend); err != nil {
			t.Fatal(err)
		}
		if backend != 0 {
			t.Logf("observed ordered SQL block backend=%d blocker=%d statement=%s", backend, blocker, statement)
			return backend
		}
		select {
		case <-ctx.Done():
			t.Fatal("expected ordered SQL lock not observed")
		case <-ticker.C:
		}
	}
}

const pushStatusTopic = "com.apple.mgmt.External.11111111-1111-4111-8111-111111111111"

const pushStatusHint = "Renew using the original account (self-reported fixture)"

type pushStatusHTTP struct {
	h      *testdb.Harness
	server *httptest.Server
	edges  *pushStatusEdges
}

type pushStatusResponse struct {
	code   int
	header http.Header
	body   []byte
	err    error
}

func newPushStatusHTTP(ctx context.Context, t *testing.T, h *testdb.Harness, s auth.Session) *pushStatusHTTP {
	t.Helper()
	bindPushStatusBrowser(ctx, t, h, s)
	edges := &pushStatusEdges{}
	signer, err := onboarding.NewSigningClient("https://signing.example.test/sign", &http.Client{Transport: edges, Timeout: time.Second}, edges)
	if err != nil {
		t.Fatal(err)
	}
	service, err := httpapi.NewMDMPushOnboardingService(h.ApplicationPool(), edges, signer)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err = httpapi.MountMDMPushOnboardingRoutes(router, httpapi.MDMPushOnboardingRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(router)
	t.Cleanup(server.Close)
	server.Client().Timeout = 20 * time.Second
	return &pushStatusHTTP{h: h, server: server, edges: edges}
}

func (f *pushStatusHTTP) get(ctx context.Context) pushStatusResponse {
	request := pushStatusRequest(ctx)
	request.URL.Scheme = "https"
	request.URL.Host = strings.TrimPrefix(f.server.URL, "https://")
	request.RequestURI = ""
	response, err := f.server.Client().Do(request)
	if err != nil {
		return pushStatusResponse{err: err}
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(response.Body, 64<<10))
	return pushStatusResponse{code: response.StatusCode, header: response.Header.Clone(), body: body, err: err}
}

func (f *pushStatusHTTP) check(ctx context.Context, t *testing.T, name string, code int, status string, pending bool) {
	t.Helper()
	// Snapshot all onboarding state in the TEST only; never publish its private
	// fields. The production read has no access to these values.
	var before, after string
	var lower, upper time.Time
	snapshot := `SELECT jsonb_build_array((SELECT jsonb_agg(to_jsonb(c) ORDER BY credential_kind) FROM mdm_instance_credentials c),(SELECT jsonb_agg(to_jsonb(p)) FROM mdm_push_onboarding_sessions p),(SELECT jsonb_agg(to_jsonb(k) ORDER BY custody_id) FROM mdm_push_custody k))::text`
	// Missing-relation dependency control intentionally cannot snapshot pending.
	canSnapshot := name != "sql-unavailable"
	if canSnapshot {
		if err := f.h.ApplicationPool().QueryRow(ctx, snapshot).Scan(&before); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.h.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&lower); err != nil {
		t.Fatal(err)
	}
	r := f.get(ctx)
	if r.err != nil {
		t.Fatal(r.err)
	}
	if err := f.h.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&upper); err != nil {
		t.Fatal(err)
	}
	facts := map[string]any{"expectedStatus": code, "databaseLower": lower.UTC(), "databaseUpper": upper.UTC()}
	if code == 200 {
		facts["certificateStatus"] = status
		facts["pending"] = pending
		if status != "" {
			facts["topic"] = pushStatusTopic
			facts["accountHint"] = pushStatusHint
		}
	} else {
		facts["metadataDisclosure"] = false
	}
	capturePushStatus(t, name, r, facts)
	if canSnapshot {
		if err := f.h.ApplicationPool().QueryRow(ctx, snapshot).Scan(&after); err != nil {
			t.Fatal(err)
		}
		if before != after {
			t.Fatal("status wrote onboarding/custody state")
		}
	}
	if r.code != code {
		t.Fatalf("%s mounted PG status=%d want %d: %s", name, r.code, code, r.body)
	}
	if r.header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%s missing no-store", name)
	}
	if code != 200 {
		assertPushStatusFailure(t, r, code)
		return
	}
	var dto map[string]json.RawMessage
	if err := json.Unmarshal(r.body, &dto); err != nil {
		t.Fatal(err)
	}
	if len(dto) != 3 || dto["readAt"] == nil || dto["certificate"] == nil || dto["pending"] == nil {
		t.Fatalf("not closed status DTO: %s", r.body)
	}
	var readAt time.Time
	var actualPending bool
	if err := json.Unmarshal(dto["readAt"], &readAt); err != nil {
		t.Fatal(err)
	}
	if readAt.IsZero() || readAt.Before(lower) || readAt.After(upper) || !strings.HasSuffix(string(dto["readAt"]), "Z\"") {
		t.Fatalf("not DB observation UTC time: %s", dto["readAt"])
	}
	if err := json.Unmarshal(dto["pending"], &actualPending); err != nil || actualPending != pending {
		t.Fatalf("pending=%s want %v err=%v", dto["pending"], pending, err)
	}
	if status == "" {
		if string(dto["certificate"]) != "null" {
			t.Fatalf("expected no current metadata: %s", r.body)
		}
	} else {
		var cert map[string]json.RawMessage
		if err := json.Unmarshal(dto["certificate"], &cert); err != nil {
			t.Fatal(err)
		}
		if len(cert) != 4 || string(cert["status"]) != fmt.Sprintf("%q", status) || string(cert["topic"]) != fmt.Sprintf("%q", pushStatusTopic) || string(cert["accountHint"]) != fmt.Sprintf("%q", pushStatusHint) {
			t.Fatalf("wrong/extra certificate metadata: %s", dto["certificate"])
		}
		expectedExpiry := `"2099-01-02T03:04:05Z"`
		if status == "expired" {
			expectedExpiry = `"2020-01-02T03:04:05Z"`
		}
		if string(cert["expiresAt"]) != expectedExpiry {
			t.Fatalf("expiry=%s want %s", cert["expiresAt"], expectedExpiry)
		}
	}
}

func assertPushStatusFailure(t *testing.T, r pushStatusResponse, code int) {
	t.Helper()
	var payload map[string]json.RawMessage
	if err := json.Unmarshal(r.body, &payload); err != nil {
		t.Fatal(err)
	}
	expected := "unavailable"
	if code == 403 {
		expected = "forbidden"
	}
	if code == 401 {
		expected = "unauthorized"
	}
	// Existing generic writer's authentication code is asserted by the caller's
	// HTTP code as well; no success field may survive a refusal.
	if code != 401 && string(payload["error"]) != fmt.Sprintf("%q", expected) {
		t.Fatalf("not generic %s: %s", expected, r.body)
	}
	for _, key := range []string{"readAt", "certificate", "pending", "topic", "expiresAt", "accountHint"} {
		if payload[key] != nil || bytes.Contains(r.body, []byte(pushStatusTopic)) || bytes.Contains(r.body, []byte(pushStatusHint)) {
			t.Fatalf("metadata in failure: %s", r.body)
		}
	}
	if r.header.Get("Cache-Control") != "no-store" {
		t.Fatal("failure lacks no-store")
	}
}

func capturePushStatus(t *testing.T, name string, r pushStatusResponse, facts map[string]any) {
	t.Helper()
	dir := os.Getenv("BREWMDM_PUSH_STATUS_CAPTURES")
	if dir == "" {
		return
	}
	// Explicit header allowlist: never write request headers, cookies or tokens.
	artifact := struct {
		Status   int               `json:"status"`
		Headers  map[string]string `json:"headers"`
		Body     json.RawMessage   `json:"body"`
		Expected map[string]any    `json:"expectedFixtureFacts"`
	}{r.code, map[string]string{"Cache-Control": r.header.Get("Cache-Control"), "Content-Type": r.header.Get("Content-Type")}, r.body, facts}
	data, err := json.MarshalIndent(artifact, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	//nolint:gosec // name is a fixed in-test artifact label, never external input.
	if err = os.WriteFile(filepath.Join(dir, name+".json"), append(data, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}

func bindPushStatusBrowser(ctx context.Context, t *testing.T, h *testdb.Harness, s auth.Session) {
	t.Helper()
	token := sha256.Sum256(append([]byte("brewmdm.session-token/v1\x00"), bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))...))
	csrf := sha256.Sum256(append([]byte("brewmdm.session-csrf/v1\x00"), bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes))...))
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE sessions SET token_digest=$1,csrf_digest=$2 WHERE id=$3`, token[:], csrf[:], s.ID); err != nil {
		t.Fatal(err)
	}
}

func seedPushStatusPending(ctx context.Context, t *testing.T, h *testdb.Harness) {
	t.Helper()
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx) //nolint:errcheck
	repo, err := onboarding.NewPostgresRepository(tx)
	if err != nil {
		t.Fatal(err)
	}
	csr := []byte("synthetic public CSR")
	_, err = repo.Start(ctx, onboarding.Pending{ID: uuid.New(), IdempotencyDigest: sha256.Sum256([]byte(uuid.NewString())), Key: onboarding.Coordinate{Reference: "test/missing-material", VersionLocator: "test/immutable"}, CSRDER: csr, CSRDigest: sha256.Sum256(csr), CreatedAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func seedPushStatusBrokenMaterial(ctx context.Context, t *testing.T, h *testdb.Harness) {
	t.Helper()
	// Public, synthetic non-secret garbage with valid storage shape. No real key,
	// certificate, wrapping provider or custody API is needed to read metadata.
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_push_custody (custody_id,custody_version,dek_generation,aad_version,key_nonce,key_ciphertext,key_tag,public_key_der,public_key_digest,certificate_record_id,certificate_nonce,certificate_ciphertext,certificate_tag,certificate_digest) VALUES ('33333333-3333-4333-8333-333333333333',2,1,1,decode(repeat('00',12),'hex'),'broken fixture',decode(repeat('00',16),'hex'),'broken fixture',decode(repeat('00',32),'hex'),'44444444-4444-4444-8444-444444444444',decode(repeat('00',12),'hex'),'broken fixture',decode(repeat('00',16),'hex'),decode(repeat('00',32),'hex'))`); err != nil {
		t.Fatal(err)
	}
}

func seedPushStatusCurrent(ctx context.Context, t *testing.T, h *testdb.Harness) {
	t.Helper()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_instance_credentials (credential_kind,secret_reference,secret_version_locator,push_topic,expires_at,account_hint) VALUES ('push-certificate','test/missing-material','test/immutable',$1,'2099-01-02T03:04:05Z',$2)`, pushStatusTopic, pushStatusHint); err != nil {
		t.Fatal(err)
	}
}

func pushStatusRequest(ctx context.Context) *http.Request {
	request := httptest.NewRequest(http.MethodGet, "/api/v1/mdm/onboarding/status", nil).WithContext(ctx)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	addOnboardingBrowserCredentials(request)
	return request
}

type pushStatusEdges struct{ calls atomic.Int64 }

func (e *pushStatusEdges) fail() error { e.calls.Add(1); return onboarding.ErrUnavailable }

func (e *pushStatusEdges) GenerateAndStore(context.Context, uuid.UUID) (onboarding.Coordinate, error) {
	return onboarding.Coordinate{}, e.fail()
}

func (e *pushStatusEdges) PublicKey(context.Context, onboarding.Coordinate) (crypto.PublicKey, error) {
	return nil, e.fail()
}

func (e *pushStatusEdges) CreateCSR(context.Context, onboarding.Coordinate) ([]byte, error) {
	return nil, e.fail()
}

func (e *pushStatusEdges) StoreCertificate(context.Context, uuid.UUID, onboarding.Coordinate, []byte) (onboarding.Coordinate, error) {
	return onboarding.Coordinate{}, e.fail()
}

func (e *pushStatusEdges) Bearer(context.Context) (string, error) { return "", e.fail() }

func (e *pushStatusEdges) RoundTrip(*http.Request) (*http.Response, error) { return nil, e.fail() }
