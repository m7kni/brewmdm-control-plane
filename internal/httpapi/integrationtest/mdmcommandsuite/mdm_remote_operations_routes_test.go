package mdmcommandsuite

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	migrations "github.com/m7kni/brewmdm-control-plane/db/migrations"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/remoteops"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

// Five commands are built from the payload keys in Apple's immutable revision
// 09f249a06e7e3289930bf6d05f38fb562f748ebf, mdm/commands/{device.restart,
// device.shutdown,remotedesktop.enable,remotedesktop.disable,user.unlock}.yaml.
// No endpoint or Apple service is contacted by these local fixtures.
func TestMDMRemoteOperationsCanonicalTargetRejectsUserEnrollmentDevice(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := remoteOperationsRouter(t, "owner")
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET enrolment_type='user-enrollment-device',supervised=true`); err != nil {
		t.Fatal(err)
	}
	var enrollment string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT enrollment FROM mdm_enrolment_validation_target WHERE enrolment_id='33333333-3333-4333-8333-333333333333'`).Scan(&enrollment); err != nil || enrollment != "user" {
		t.Fatalf("causal UE-device fixture target=%q err=%v", enrollment, err)
	}
	for _, command := range []string{"RestartDevice", "ShutDownDevice"} {
		t.Run(command, func(t *testing.T) {
			response := httptest.NewRecorder()
			router.ServeHTTP(response, remoteOperationRequest(token, csrf, `{"command":"`+command+`"}`, "ue-device-refusal-"+uuid.NewString()))
			if response.Code != http.StatusBadRequest {
				t.Errorf("canonical UE-device %s = %d %s; want 400", command, response.Code, response.Body.String())
			}
			assertRemoteEffects(t, h, 0)
		})
	}
}

func TestMDMRemoteOperationsPublicOwnerEnqueue(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := remoteOperationsRouter(t, "owner")
	ctx := context.Background()
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE mdm_enrolments SET supervised=true`); err != nil {
		t.Fatal(err)
	}
	commands := []string{"RestartDevice", "ShutDownDevice", "EnableRemoteDesktop", "DisableRemoteDesktop", "UnlockUserAccount", "DeleteUser"}
	for _, command := range commands {
		t.Run(command, func(t *testing.T) {
			body := map[string]any{"command": command}
			if command == "UnlockUserAccount" || command == "DeleteUser" {
				body["userName"] = "local-user-value-not-audit"
			}
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			request := ownerLogRequestWithCredentials(http.MethodPost, "/api/v1/mdm/enrolments/33333333-3333-4333-8333-333333333333/remote-operations", bytes.NewBuffer(raw), token, csrf)
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", ownerEnrollmentTestOrigin)
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.Header.Set("Sec-Fetch-Mode", "cors")
			request.Header.Set("Idempotency-Key", "remote-operations-"+uuid.NewString())
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != http.StatusAccepted {
				t.Fatalf("enqueue %s = %d %s; want 202", command, response.Code, response.Body.String())
			}
			var receipt struct {
				CommandUUID string `json:"commandUuid"`
				State       string `json:"state"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &receipt); err != nil || receipt.State != "queued" {
				t.Fatalf("receipt=%s err=%v", response.Body.String(), err)
			}
			var wire []byte
			if err := h.ApplicationPool().QueryRow(ctx, `SELECT raw_payload FROM mdm_commands WHERE command_uuid=$1 AND request_type=$2`, receipt.CommandUUID, command).Scan(&wire); err != nil {
				t.Fatal(err)
			}
			var payload map[string]any
			if err := plist.Unmarshal(wire, &payload); err != nil {
				t.Fatal(err)
			}
			fields, ok := payload["Command"].(map[string]any)
			if !ok || fields["RequestType"] != command || payload["CommandUUID"] != receipt.CommandUUID {
				t.Fatalf("wire=%v", payload)
			}
			if (command == "UnlockUserAccount" || command == "DeleteUser") && fields["UserName"] != "local-user-value-not-audit" {
				t.Fatalf("%s wire=%v", command, fields)
			}
			if command == "DeleteUser" {
				// Apple supports neither key on macOS; neither is ever sent.
				if _, forced := fields["ForceDeletion"]; forced || fields["DeleteAllUsers"] != nil || len(fields) != 2 {
					t.Fatalf("DeleteUser wire=%v", fields)
				}
			}
		})
	}
	if _, err := h.MigrationPool().Exec(ctx, `UPDATE users SET state='disabled',disabled_at=now() WHERE id IN (SELECT user_id FROM sessions)`); err != nil {
		t.Fatal(err)
	}
	queue := mdmcommand.NewPostgresQueue(h.ApplicationPool())
	result, err := queue.ReportAndNext(ctx, uuid.MustParse("33333333-3333-4333-8333-333333333333"), mdmcommand.Result{Status: "Idle"})
	if err != nil || result.Command != nil {
		t.Fatalf("remote operation after Owner left: sent=%t, %v", result.Command != nil, err)
	}
	var closed int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_enrolment_queue q JOIN mdm_commands c ON c.id=q.command_id JOIN sessions s ON s.user_id=c.requested_by_user_id WHERE q.closed_reason='requester-ended'`).Scan(&closed); err != nil || closed != len(commands) {
		t.Fatalf("closed remote operations %d: %v", closed, err)
	}

}

func remoteOperationsRouter(t *testing.T, role string) (http.Handler, []byte, []byte, *testdb.Harness) {
	t.Helper()
	// Preserve the real existing session/enrolment collaborators.
	_, token, csrf, h := productionMDMProfileRemovalRouter(t, role)
	// The profile fixture already applies the complete current schema, including
	// remote-operation receipts; do not apply that fragment a second time.
	router := chi.NewRouter()
	if err := httpapi.MountMDMRemoteOperationsRoutes(router, httpapi.MDMRemoteOperationsRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: remoteops.NewService(h.ApplicationPool(), audit.NewPostgresAppender()), ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
		t.Fatal(err)
	}
	return router, token, csrf, h
}

func remoteOperationRequest(token, csrf []byte, body, key string) *http.Request {
	r := ownerLogRequestWithCredentials(http.MethodPost, "/api/v1/mdm/enrolments/33333333-3333-4333-8333-333333333333/remote-operations", bytes.NewBufferString(body), token, csrf)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", ownerEnrollmentTestOrigin)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("Sec-Fetch-Mode", "cors")
	r.Header.Set("Idempotency-Key", key)
	return r
}

func TestMDMRemoteOperationsDenialAndReplay(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := remoteOperationsRouter(t, "owner")
	ctx := context.Background()
	send := func(body, key string) *httptest.ResponseRecorder {
		t.Helper()
		response := httptest.NewRecorder()
		router.ServeHTTP(response, remoteOperationRequest(token, csrf, body, key))
		return response
	}
	// Source is default-off; runtime wiring is independently exercised below.
	for _, tc := range []struct {
		name, sql, body string
		status          int
	}{
		{"missing-right", "UPDATE mdm_issued_access_rights SET rights_mask=1", `{"command":"RestartDevice"}`, 400},
		{"desktop-unsupervised", "UPDATE mdm_issued_access_rights SET rights_mask=8191; UPDATE mdm_enrolments SET supervised=false", `{"command":"EnableRemoteDesktop"}`, 400},
		{"desktop-disable-unsupervised", "", `{"command":"DisableRemoteDesktop"}`, 400},
		{"delete-user-unsupervised", "", `{"command":"DeleteUser","userName":"local-user-value-not-audit"}`, 400},
		{"old-os", "UPDATE mdm_devices SET os_version='10.12'", `{"command":"ShutDownDevice"}`, 400},
		{"non-macos", "UPDATE mdm_devices SET operating_system='iOS',os_version='27.0',platform='ios',model_family='iPhone'", `{"command":"RestartDevice"}`, 400},
		{"unknown-version", "UPDATE mdm_devices SET operating_system='macOS',os_version=NULL,platform='macos',model_family='Mac'", `{"command":"RestartDevice"}`, 400},
		{"user-channel", "UPDATE mdm_devices SET os_version='26.0'; INSERT INTO mdm_users(user_channel_id,device_channel_id) SELECT 'user-channel',device_channel_id FROM mdm_enrolments; UPDATE mdm_enrolments SET enrolment_type='user',user_channel_id='user-channel',normalised_id=device_channel_id||':user-channel'", `{"command":"UnlockUserAccount","userName":"local-user-value-not-audit"}`, 400},
		{"checked-out", "UPDATE mdm_enrolments SET enrolment_type='device',user_channel_id=NULL,normalised_id=device_channel_id,checked_out=true", `{"command":"RestartDevice"}`, 409},
		{"missing-issued-rights", "UPDATE mdm_enrolments SET checked_out=false; DELETE FROM mdm_issued_access_rights", `{"command":"UnlockUserAccount","userName":"local-user-value-not-audit"}`, 409},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.sql != "" {
				if _, err := h.MigrationPool().Exec(ctx, tc.sql); err != nil {
					t.Fatal(err)
				}
			}
			response := send(tc.body, "denial-"+uuid.NewString())
			if response.Code != tc.status {
				t.Fatalf("%s=%d %s", tc.name, response.Code, response.Body.String())
			}
		})
	}
	for _, body := range []string{`{"command":"DeleteUser"}`, `{"command":"DeleteUser","userName":""}`, `{"command":"DeleteUser","userName":" user"}`, `{"command":"DeleteUser","userName":"user","forceDeletion":true}`, `{"command":"DeleteUser","userName":"user","deleteAllUsers":true}`, `{"command":"TriggerEnhancedLogCollection"}`, `{"command":"CancelEnhancedLogCollection"}`, `{"command":"DeviceLock"}`, `{"command":"EraseDevice"}`, `{"command":"UnlockUserAccount"}`, `{"command":"RestartDevice","userName":""}`, `{"command":"RestartDevice","command":"ShutDownDevice"}`} {
		if response := send(body, "excluded-"+uuid.NewString()); response.Code != 400 {
			t.Fatalf("excluded=%d %s", response.Code, response.Body.String())
		}
	}
	assertRemoteEffects(t, h, 0)
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES('33333333-3333-4333-8333-333333333333',8191)`); err != nil {
		t.Fatal(err)
	}
	body := `{"command":"UnlockUserAccount","userName":"local-user-value-not-audit"}`
	first := send(body, "remote-replay-key-0001")
	if first.Code != 202 {
		t.Fatalf("first=%d %s", first.Code, first.Body.String())
	}
	replay := send(body, "remote-replay-key-0001")
	if replay.Code != 202 || replay.Body.String() != first.Body.String() {
		t.Fatalf("replay=%d %s", replay.Code, replay.Body.String())
	}
	conflict := send(`{"command":"RestartDevice"}`, "remote-replay-key-0001")
	if conflict.Code != 409 {
		t.Fatalf("conflict=%d %s", conflict.Code, conflict.Body.String())
	}
	assertRemoteEffects(t, h, 1)
	var leaked int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE data::text LIKE '%local-user-value-not-audit%'`).Scan(&leaked); err != nil || leaked != 0 {
		t.Fatalf("audit leak=%d err=%v", leaked, err)
	}
	// Every replay and new operation re-proves exact current authority.
	// These cases vary provenance and role independently of the step-up window,
	// which the OIDC role and proof matrix covers. A session no provider proves
	// is refused before the service.
	for _, tc := range []struct {
		sql  string
		want int
	}{
		{`UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 day'; UPDATE oidc_identities SET state='disabled',disabled_at=clock_timestamp()`, 401},
		{`UPDATE oidc_identities SET state='active',disabled_at=NULL; UPDATE sessions SET fresh_at=clock_timestamp(),oidc_identity_id=NULL`, 401},
		{`UPDATE sessions SET oidc_identity_id=(SELECT id FROM oidc_identities LIMIT 1); UPDATE oidc_connections SET state='disabled',disabled_at=clock_timestamp()`, 401},
		{`UPDATE oidc_connections SET state='active',disabled_at=NULL; UPDATE access_assignments SET role='auditor'`, 403},
	} {
		if _, err := h.MigrationPool().Exec(ctx, tc.sql); err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"remote-replay-key-0001", "authority-" + uuid.NewString()} {
			if response := send(body, key); response.Code != tc.want {
				t.Fatalf("stale authority=%d want=%d %s", response.Code, tc.want, response.Body.String())
			}
		}
	}
	assertRemoteEffects(t, h, 1)
}

func assertRemoteEffects(t *testing.T, h *testdb.Harness, want int) {
	t.Helper()
	var commands, queue, audits, receipts int
	if err := h.ApplicationPool().QueryRow(context.Background(), `SELECT (SELECT count(*) FROM mdm_commands),(SELECT count(*) FROM mdm_enrolment_queue),(SELECT count(*) FROM audit_events WHERE event_type='mdm.remote-operation.requested'),(SELECT count(*) FROM mdm_remote_operation_receipts)`).Scan(&commands, &queue, &audits, &receipts); err != nil {
		t.Fatal(err)
	}
	if commands != want || queue != want || audits != want || receipts != want {
		t.Fatalf("effects=(%d,%d,%d,%d), want all %d", commands, queue, audits, receipts, want)
	}
}

func TestMDMRemoteOperationsAuditRollbackAndCSRF(t *testing.T) {
	t.Parallel()
	router, token, csrf, h := remoteOperationsRouter(t, "owner")
	ctx := context.Background()
	if _, err := h.MigrationPool().Exec(ctx, `CREATE SEQUENCE remote_audit_attempt; GRANT USAGE, SELECT ON SEQUENCE remote_audit_attempt TO brewmdm_app; CREATE FUNCTION reject_remote_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.event_type='mdm.remote-operation.requested' THEN PERFORM nextval('remote_audit_attempt'); RAISE EXCEPTION 'fixture audit refusal'; END IF; RETURN NEW; END $$; CREATE TRIGGER reject_remote_audit BEFORE INSERT ON audit_events FOR EACH ROW EXECUTE FUNCTION reject_remote_audit()`); err != nil {
		t.Fatal(err)
	}
	body := `{"command":"RestartDevice"}`
	response := httptest.NewRecorder()
	router.ServeHTTP(response, remoteOperationRequest(token, csrf, body, "audit-rollback-key-0001"))
	if response.Code != 503 {
		t.Fatalf("rollback=%d %s", response.Code, response.Body.String())
	}
	// Sequence state survives transaction rollback: a dependency 503 before the
	// audit append cannot masquerade as successful audit-failure coverage.
	var auditReached bool
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT is_called FROM remote_audit_attempt`).Scan(&auditReached); err != nil || !auditReached {
		t.Fatalf("audit trigger reached=%v err=%v", auditReached, err)
	}
	assertRemoteEffects(t, h, 0)
	if _, err := h.MigrationPool().Exec(ctx, `DROP TRIGGER reject_remote_audit ON audit_events`); err != nil {
		t.Fatal(err)
	}
	request := remoteOperationRequest(token, csrf, body, "audit-rollback-key-0001")
	request.Header.Del("X-CSRF-Token")
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != 401 {
		t.Fatalf("missing CSRF=%d", response.Code)
	}
	assertRemoteEffects(t, h, 0)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, remoteOperationRequest(token, csrf, body, "audit-rollback-key-0001"))
	if response.Code != 202 {
		t.Fatalf("retry=%d %s", response.Code, response.Body.String())
	}
	assertRemoteEffects(t, h, 1)
}

// Exercise canonical fresh install and the exact 035 upgrade, rather than the
// smaller mounted-route fixture, including real new-write CHECK enforcement.
func TestMDMRemoteOperationsCanonicalAnd035Audit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	current, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	index035 := -1
	for index, step := range current.Steps {
		if step.ID == "035" {
			index035 = index
			break
		}
	}
	if index035 < 0 || current.Steps[index035].FromDigest != "625943ddb592651f1973c0bc748ecb41be8a29d5da4edfa8d10690dd8328df86" {
		t.Fatal("expected assigned actual-parent migration 035")
	}
	compressed, err := migrations.Files.ReadFile("snapshots/" + current.Steps[index035].FromDigest + ".sql.gz")
	if err != nil {
		t.Fatal(err)
	}
	reader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	priorSQL, readErr := io.ReadAll(reader)
	closeErr := reader.Close()
	if readErr != nil || closeErr != nil {
		t.Fatalf("snapshot read=%v close=%v", readErr, closeErr)
	}
	prior := appschema.Source{SQL: priorSQL, Digest: sha256.Sum256(priorSQL), Steps: current.Steps[:index035]}
	if prior.HexDigest() != current.Steps[index035].FromDigest {
		t.Fatal("predecessor snapshot digest mismatch")
	}
	for _, mode := range []string{"fresh", "forward035"} {
		t.Run(mode, func(t *testing.T) {
			h := testdb.StartEmpty(t)
			if err := appschema.Apply(ctx, h.MigrationPool(), prior); err != nil {
				t.Fatal(err)
			}
			actor, subject, command := uuid.New(), uuid.New(), uuid.New()
			data := `{"schemaVersion":1,"commandUuid":"` + command.String() + `","command":"RestartDevice"}`
			insert := func(event string, user, device, target any, body string, wantCode string) {
				t.Helper()
				tx, err := h.ApplicationPool().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(ctx) }()
				_, err = tx.Exec(ctx, `INSERT INTO audit_events(event_type,actor_user_id,actor_device_id,subject_id,occurred_at,data) VALUES($1,$2,$3,$4,clock_timestamp(),$5::jsonb)`, event, user, device, target, body)
				var pgErr *pgconn.PgError
				if wantCode == "" {
					if err != nil {
						t.Fatalf("valid %s insert refused: %v", event, err)
					}
				} else if !errors.As(err, &pgErr) || pgErr.Code != wantCode {
					t.Fatalf("%s insert err=%v, want SQLSTATE %s", event, err, wantCode)
				}
			}
			// Before migration 301 a check refuses a name that is not listed. After it, the event table does.
			oldEvents := func(unlisted string) {
				t.Helper()
				insert("foundation.started", nil, nil, nil, `{}`, "")
				insert("foundation.started", actor, nil, nil, `{}`, "23514")
				insert("foundation.started", nil, nil, nil, `{"extra":true}`, "23514")
				insert("unknown.remote-operation", actor, nil, subject, `{}`, unlisted)
			}
			oldEvents("23514")
			insert("mdm.remote-operation.requested", actor, nil, subject, data, "23514")
			if _, err := h.ApplicationPool().Exec(ctx, `SELECT 1 FROM mdm_remote_operation_receipts`); err == nil {
				t.Fatal("predecessor unexpectedly has remote receipts")
			} else {
				var pgErr *pgconn.PgError
				if !errors.As(err, &pgErr) || pgErr.Code != "42P01" {
					t.Fatalf("missing-schema control: %v", err)
				}
			}
			if mode == "fresh" {
				h.Reset(t)
			}
			if err := appschema.Apply(ctx, h.MigrationPool(), current); err != nil {
				t.Fatal(err)
			}
			insert("mdm.remote-operation.requested", actor, nil, subject, data, "")
			insert("mdm.remote-operation.requested", actor, nil, subject, `{"schemaVersion":1,"commandUuid":"`+uuid.NewString()+`","command":"DeleteUser"}`, "")
			oldEvents("23503")
			for _, body := range []string{`{}`, `null`, `[]`, `{"schemaVersion":1,"commandUuid":null,"command":"RestartDevice"}`, `{"schemaVersion":null,"commandUuid":"` + command.String() + `","command":"RestartDevice"}`, `{"schemaVersion":1,"commandUuid":"` + command.String() + `","command":null}`, `{"schemaVersion":1,"commandUuid":"` + command.String() + `","command":"EraseDevice"}`, `{"schemaVersion":1,"commandUuid":"00000000-0000-0000-0000-000000000000","command":"RestartDevice"}`, `{"schemaVersion":1,"commandUuid":"` + command.String() + `","command":"RestartDevice","userName":"must-not-audit"}`} {
				insert("mdm.remote-operation.requested", actor, nil, subject, body, "23514")
			}
			insert("mdm.remote-operation.requested", nil, nil, subject, data, "23514")
			insert("mdm.remote-operation.requested", actor, uuid.New(), subject, data, "23514")
			insert("mdm.remote-operation.requested", actor, nil, nil, data, "23514")
			insert("mdm.remote-operation.requested", uuid.Nil, nil, subject, data, "23514")
			entry, err := audit.NewMDMRemoteOperationRequested(actor, subject, command, "RestartDevice", time.Now().UTC())
			if err != nil {
				t.Fatal(err)
			}
			counts := func() (events, outbox int) {
				t.Helper()
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_events WHERE event_type='mdm.remote-operation.requested'),(SELECT count(*) FROM outbox_events WHERE topic='audit.event-recorded')`).Scan(&events, &outbox); err != nil {
					t.Fatal(err)
				}
				return
			}
			beforeEvents, beforeOutbox := counts()
			for _, commit := range []bool{false, true} {
				tx, err := h.ApplicationPool().Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if err := audit.NewPostgresAppender().Append(ctx, tx, entry); err != nil {
					_ = tx.Rollback(ctx)
					t.Fatal(err)
				}
				if commit {
					err = tx.Commit(ctx)
				} else {
					err = tx.Rollback(ctx)
				}
				if err != nil {
					t.Fatal(err)
				}
				want := 0
				if commit {
					want = 1
				}
				if events, outbox := counts(); events != beforeEvents+want || outbox != beforeOutbox+want {
					t.Fatalf("commit=%v event/outbox=(%d,%d), baseline=(%d,%d)", commit, events, outbox, beforeEvents, beforeOutbox)
				}
			}
			readRows := func() string {
				t.Helper()
				var rows string
				if err := h.ApplicationPool().QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(e) ORDER BY id)::text FROM audit_events e WHERE event_type='mdm.remote-operation.requested'`).Scan(&rows); err != nil {
					t.Fatal(err)
				}
				return rows
			}
			beforeRows := readRows()
			// The application role cannot UPDATE audit at all. The trusted schema
			// owner reaches the CHECK, proving NOT VALID still checks new updates.
			for _, wantCode := range []string{"42501", "23514"} {
				pool := h.ApplicationPool()
				if wantCode == "23514" {
					pool = h.MigrationPool()
				}
				tx, err := pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				_, updateErr := tx.Exec(ctx, `UPDATE audit_events SET data='{}'::jsonb WHERE event_type='mdm.remote-operation.requested'`)
				rollbackErr := tx.Rollback(ctx)
				var pgErr *pgconn.PgError
				if !errors.As(updateErr, &pgErr) || pgErr.Code != wantCode || rollbackErr != nil {
					t.Fatalf("audit UPDATE want=%s err=%v rollback=%v", wantCode, updateErr, rollbackErr)
				}
				if afterRows := readRows(); afterRows != beforeRows {
					t.Fatalf("refused UPDATE %s changed audit rows", wantCode)
				}
			}
		})
	}
}
