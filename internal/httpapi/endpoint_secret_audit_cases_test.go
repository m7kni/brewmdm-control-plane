package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

const endpointAuditValue = "SYNTHETIC_PRIVATE_VALUE_7c18a83"
const endpointAuditName = "SYNTHETIC_PRIVATE_NAME_9e972d"
const endpointAuditEnv = "SYNTHETIC_PRIVATE_ENV_5B279C"

func (f *endpointAuditFixture) create(t *testing.T) string {
	t.Helper()
	body := `{"displayName":"` + endpointAuditName + `","environmentVariableName":"` + endpointAuditEnv + `","value":"` + endpointAuditValue + `","targets":{"endpointIds":["77777777-7777-4777-8777-777777777777"],"groupIds":[]}}`
	response := f.request(http.MethodPost, "/api/v1/endpoint-secrets", body)
	if response.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", response.Code, response.Body.String())
	}
	var metadata struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &metadata); err != nil || metadata.ID == "" {
		t.Fatalf("created metadata: %v", err)
	}
	return metadata.ID
}
func (f *endpointAuditFixture) assertFact(t *testing.T, access, subject string, count int) {
	t.Helper()
	data := map[string]any{"schemaVersion": 1, "valueClass": "endpoint-secret", "access": access, "stepUp": "session"}
	if access == "list" {
		data["itemCount"] = count
	}
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	var matches int
	err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM audit_events WHERE event_type='sensitive.value.read' AND actor_user_id='11111111-1111-4111-8111-111111111111' AND actor_device_id IS NULL AND COALESCE(subject_id::text,'')=$1 AND data=$2::jsonb`, subject, raw).Scan(&matches)
	if err != nil || matches != 1 {
		t.Fatalf("%s exact closed fact count=%d error=%v", access, matches, err)
	}
}
func TestEndpointSecretMetadataReadDetailAndCanariesHTTP(t *testing.T) {
	t.Parallel()
	f := newEndpointAuditFixture(t)
	id := f.create(t)
	// Mutation-result assembly is not an audited metadata read.
	if count := f.auditCount(t); count != 0 {
		t.Fatalf("set emitted %d reads", count)
	}
	for _, path := range []string{"/api/v1/endpoint-secrets", "/api/v1/endpoint-secrets/" + id} {
		response := f.request(http.MethodGet, path, "")
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("metadata read: %d %s", response.Code, response.Body.String())
		}
		if !strings.Contains(response.Body.String(), endpointAuditName) || strings.Contains(response.Body.String(), endpointAuditValue) || strings.Contains(response.Body.String(), `"value"`) || strings.Contains(response.Body.String(), "ciphertext") {
			t.Fatal("metadata response shape is wrong")
		}
	}
	if count := f.auditCount(t); count != 2 {
		t.Fatalf("list/detail emitted %d reads, want 2", count)
	}
	f.assertFact(t, "list", "", 1)
	f.assertFact(t, "detail", id, 0)
	var outboxCount int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM outbox_events WHERE payload->>'auditEventId' IN (SELECT id::text FROM audit_events WHERE event_type='sensitive.value.read')`).Scan(&outboxCount); err != nil || outboxCount != 2 {
		t.Fatalf("atomic outbox count=%d error=%v", outboxCount, err)
	}
	// Exercise the actual raw audit export, not a projection or a hand-built JSON proxy.
	exports, err := auditexport.NewService(f.h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	for _, format := range []auditexport.Format{auditexport.JSON, auditexport.CSV} {
		artifact, err := exports.Export(f.ctx, "11111111-1111-4111-8111-111111111111", auditexport.Scope{EventTypes: []string{"sensitive.value.read"}}, format)
		if err != nil || artifact.RowCount != 2 {
			t.Fatalf("audit export rows=%d error=%v", artifact.RowCount, err)
		}
		if !bytes.Contains(artifact.Content, []byte("sensitive.value.read")) {
			t.Fatal("export did not observe real read events")
		}
		f.assertCanariesAbsent(t, artifact.Content)
	}
	var auditRows string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT jsonb_agg(to_jsonb(e))::text FROM audit_events e`).Scan(&auditRows); err != nil {
		t.Fatal(err)
	}
	f.assertCanariesAbsent(t, []byte(auditRows))
	if f.logs.Len() == 0 {
		t.Fatal("request logger was not exercised")
	}
	f.assertCanariesAbsent(t, f.logs.Bytes())
}
func (f *endpointAuditFixture) assertCanariesAbsent(t *testing.T, raw []byte) {
	t.Helper()
	digest := sha256.Sum256([]byte(endpointAuditValue))
	var ciphertext []byte
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT ciphertext FROM endpoint_secret_revisions LIMIT 1`).Scan(&ciphertext); err != nil {
		t.Fatal(err)
	}
	for _, canary := range []string{endpointAuditValue, endpointAuditName, endpointAuditEnv, hex.EncodeToString(digest[:]), hex.EncodeToString(ciphertext), `"valueLength"`, `"ciphertext"`, `"reason"`, `"digest"`, `"environmentVariableName"`, `"displayName"`} {
		if bytes.Contains(raw, []byte(canary)) {
			t.Fatalf("private canary or forbidden key leaked (key/value omitted)")
		}
	}
}
func TestEndpointSecretMetadataReadAuthorizationAndFreshWritesHTTP(t *testing.T) {
	t.Parallel()
	f := newEndpointAuditFixture(t)
	id := f.create(t)
	// Stale proof does not remove ordinary general-session metadata authority.
	f.exec(t, `UPDATE sessions SET fresh_at=clock_timestamp()-($1::double precision * interval '1 second')`, authz.FreshnessWindow.Seconds()+1)
	for _, path := range []string{"/api/v1/endpoint-secrets", "/api/v1/endpoint-secrets/" + id} {
		if response := f.request(http.MethodGet, path, ""); response.Code != http.StatusOK {
			t.Fatalf("stale metadata read=%d", response.Code)
		}
		for _, csrf := range []string{"", "mismatched"} {
			req := endpointSecretOwnerRequest(http.MethodGet, path, "").WithContext(f.ctx)
			req.Body = nil
			req.Header.Del("Content-Type")
			if csrf == "" {
				req.Header.Del("X-CSRF-Token")
			} else {
				req.Header.Set("X-CSRF-Token", csrf)
			}
			response := httptest.NewRecorder()
			f.router.ServeHTTP(response, req)
			if response.Code != http.StatusUnauthorized || strings.Contains(response.Body.String(), endpointAuditName) {
				t.Fatalf("invalid CSRF read=%d", response.Code)
			}
		}
	}
	body := `{"displayName":"Other synthetic","environmentVariableName":"OTHER_SYNTHETIC","value":"synthetic","targets":{"endpointIds":["77777777-7777-4777-8777-777777777777"],"groupIds":[]}}`
	for _, tc := range []struct{ method, path, body string }{{http.MethodPost, "/api/v1/endpoint-secrets", body}, {http.MethodPost, "/api/v1/endpoint-secrets/" + id + "/rotate", `{"value":"synthetic"}`}, {http.MethodDelete, "/api/v1/endpoint-secrets/" + id, ""}} {
		response := f.request(tc.method, tc.path, tc.body)
		if response.Code != http.StatusForbidden || strings.Contains(response.Body.String(), endpointAuditName) {
			t.Fatalf("stale write=%d %s", response.Code, response.Body.String())
		}
	}
	// Current persisted role, not the role at login, controls capability checks.
	f.exec(t, `UPDATE access_assignments SET role='auditor'`)
	for _, path := range []string{"/api/v1/endpoint-secrets", "/api/v1/endpoint-secrets/" + id} {
		if response := f.request(http.MethodGet, path, ""); response.Code != http.StatusForbidden {
			t.Fatalf("missing capability read=%d", response.Code)
		}
	}
	f.exec(t, `UPDATE access_assignments SET role='owner'`)
	f.exec(t, `UPDATE sessions SET idle_expires_at=clock_timestamp()-interval '1 second'`)
	if response := f.request(http.MethodGet, "/api/v1/endpoint-secrets/"+id, ""); response.Code != http.StatusUnauthorized {
		t.Fatalf("expired read=%d", response.Code)
	}
	if count := f.auditCount(t); count != 2 {
		t.Fatalf("refused operations emitted reads; count=%d", count)
	}
}
func TestEndpointSecretMetadataReadAuditFailuresReturnNoPayloadHTTP(t *testing.T) {
	t.Parallel()
	f := newEndpointAuditFixture(t)
	id := f.create(t)
	f.exec(t, `CREATE FUNCTION fail_sensitive_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type='sensitive.value.read' THEN RAISE EXCEPTION 'audit unavailable'; END IF; RETURN NEW; END $$`)
	for _, phase := range []string{"append", "commit"} {
		if phase == "append" {
			f.exec(t, `CREATE TRIGGER fail_sensitive BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION fail_sensitive_audit()`)
		} else {
			f.exec(t, `CREATE CONSTRAINT TRIGGER fail_sensitive AFTER INSERT ON audit_events DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fail_sensitive_audit()`)
		}
		for _, path := range []string{"/api/v1/endpoint-secrets", "/api/v1/endpoint-secrets/" + id} {
			response := f.request(http.MethodGet, path, "")
			if response.Code != http.StatusServiceUnavailable || response.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("%s failure=%d %s", phase, response.Code, response.Body.String())
			}
			for _, field := range []string{id, endpointAuditName, endpointAuditEnv, endpointAuditValue, `"items"`, `"targets"`, `"revisionId"`} {
				if strings.Contains(response.Body.String(), field) {
					t.Fatalf("%s failure leaked metadata", phase)
				}
			}
			if count := f.auditCount(t); count != 0 {
				t.Fatalf("%s failure committed %d reads", phase, count)
			}
		}
		f.exec(t, `DROP TRIGGER fail_sensitive ON audit_events`)
	}
	// A successful read after removing fault proves refusal was the audit path.
	if response := f.request(http.MethodGet, "/api/v1/endpoint-secrets/"+id, ""); response.Code != http.StatusOK || f.auditCount(t) != 1 {
		t.Fatalf("recovered read=%d", response.Code)
	}
	f.assertCanariesAbsent(t, f.logs.Bytes())
}
func TestEndpointSecretFreshWriteRechecksAfterAuthorityLockWaitHTTP(t *testing.T) {
	t.Parallel()
	f := newEndpointAuditFixture(t)
	id := f.create(t)
	blocker, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback(f.ctx) }()
	if _, err := blocker.Exec(f.ctx, `SELECT id FROM users WHERE id='11111111-1111-4111-8111-111111111111' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	var pid int
	if err := blocker.QueryRow(f.ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		done <- f.request(http.MethodPost, "/api/v1/endpoint-secrets/"+id+"/rotate", `{"value":"post-wait-synthetic"}`)
	}()
	// Observe a real blocked backend, then change authority before releasing it.
	wait := time.NewTicker(10 * time.Millisecond)
	defer wait.Stop()
	for {
		var blocked bool
		if err := f.h.AdminPool().QueryRow(f.ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			break
		}
		select {
		case response := <-done:
			t.Fatalf("write did not wait: %d", response.Code)
		case <-f.ctx.Done():
			t.Fatal(f.ctx.Err())
		case <-wait.C:
		}
	}
	if _, err := blocker.Exec(f.ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-($1::double precision * interval '1 second')`, authz.FreshnessWindow.Seconds()+1); err != nil {
		t.Fatal(err)
	}
	if err := blocker.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case response := <-done:
		if response.Code != http.StatusForbidden {
			t.Fatalf("post-wait stale write=%d", response.Code)
		}
	case <-f.ctx.Done():
		t.Fatal(f.ctx.Err())
	}
	var rotations int
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT count(*) FROM endpoint_secret_audit_events WHERE action='rotate'`).Scan(&rotations); err != nil || rotations != 0 {
		t.Fatalf("post-wait rotations=%d error=%v", rotations, err)
	}
}

// Each SQL refusal is a real application-role insert against the closed final schema.
func TestEndpointSecretSensitiveReadClosedDatabaseShape(t *testing.T) {
	t.Parallel()
	f := newEndpointAuditFixture(t)
	id := f.create(t)
	base := `{"schemaVersion":1,"valueClass":"endpoint-secret","access":"list","stepUp":"session","itemCount":0}`
	for _, tc := range []struct{ name, patch, subject, actor, device string }{
		{name: "missing actor", actor: ""},
		{name: "list subject", actor: "11111111-1111-4111-8111-111111111111", subject: id},
		{name: "device actor", actor: "11111111-1111-4111-8111-111111111111", device: "77777777-7777-4777-8777-777777777777"},
		{name: "negative count", patch: `{"itemCount":-1}`, actor: "11111111-1111-4111-8111-111111111111"},
		{name: "fraction count", patch: `{"itemCount":0.5}`, actor: "11111111-1111-4111-8111-111111111111"},
		{name: "null count", patch: `{"itemCount":null}`, actor: "11111111-1111-4111-8111-111111111111"},
		{name: "text count", patch: `{"itemCount":"0"}`, actor: "11111111-1111-4111-8111-111111111111"},
		{name: "extra value", patch: `{"value":"synthetic"}`, actor: "11111111-1111-4111-8111-111111111111"},
		{name: "extra reason", patch: `{"reasonCode":"other"}`, actor: "11111111-1111-4111-8111-111111111111"},
		{name: "reveal", patch: `{"access":"reveal"}`, actor: "11111111-1111-4111-8111-111111111111"},
		{name: "activation class", patch: `{"valueClass":"activation-lock-bypass-code"}`, actor: "11111111-1111-4111-8111-111111111111"},
		{name: "admin class", patch: `{"valueClass":"ade-local-admin-credential"}`, actor: "11111111-1111-4111-8111-111111111111"},
		{name: "detail count", patch: `{"access":"detail"}`, actor: "11111111-1111-4111-8111-111111111111", subject: id},
		{name: "step up", patch: `{"stepUp":"per-reveal-assertion"}`, actor: "11111111-1111-4111-8111-111111111111"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			patch := tc.patch
			if patch == "" {
				patch = `{}`
			}
			_, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO audit_events(event_type,actor_user_id,subject_id,actor_device_id,data,occurred_at) VALUES('sensitive.value.read',NULLIF($1,'')::uuid,NULLIF($2,'')::uuid,NULLIF($3,'')::uuid,$4::jsonb || $5::jsonb,clock_timestamp())`, tc.actor, tc.subject, tc.device, base, patch)
			var refusal *pgconn.PgError
			if !errors.As(err, &refusal) || refusal.Code != "23514" {
				t.Fatalf("want closed-shape CHECK refusal, got %v", err)
			}
		})
	}
	for _, data := range []string{`{}`, `[]`, `null`, `{"schemaVersion":1,"valueClass":"endpoint-secret","access":"detail","stepUp":"session"}`, `{"schemaVersion":1,"valueClass":"endpoint-secret","access":"list","stepUp":"session"}`} {
		_, err := f.h.ApplicationPool().Exec(f.ctx, `INSERT INTO audit_events(event_type,actor_user_id,data,occurred_at) VALUES('sensitive.value.read','11111111-1111-4111-8111-111111111111',$1::jsonb,clock_timestamp())`, data)
		var refusal *pgconn.PgError
		if !errors.As(err, &refusal) || refusal.Code != "23514" {
			t.Fatalf("want closed-shape CHECK refusal, got %v", err)
		}
	}
	if count := f.auditCount(t); count != 0 {
		t.Fatalf("refusals committed %d reads", count)
	}
	// Also reject read paths which do not describe a canonical real object.
	for _, path := range []string{"/api/v1/endpoint-secrets/not-a-uuid", "/api/v1/endpoint-secrets/00000000-0000-0000-0000-000000000000", "/api/v1/endpoint-secrets/44444444-4444-4444-8444-444444444444"} {
		response := f.request(http.MethodGet, path, "")
		if response.Code != http.StatusBadRequest && response.Code != http.StatusNotFound {
			t.Fatalf("invalid detail path status=%d", response.Code)
		}
	}
}
