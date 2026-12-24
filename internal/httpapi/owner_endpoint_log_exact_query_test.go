package httpapi

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointlogstream"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

func TestOwnerEndpointLogStreamExactResolveQuery(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startAPITokenHarness(t)
	pool := h.ApplicationPool()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.AdminPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	seedBrowser := func(role authz.Role) (auth.Session, auth.SessionCredentials) {
		t.Helper()
		actor := seedAPITokenBrowserSession(ctx, t, h, role)
		credentials, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		token := ownerEndpointLogSecretDigest("brewmdm.session-token/v1", credentials.SessionToken)
		csrf := ownerEndpointLogSecretDigest("brewmdm.session-csrf/v1", credentials.CSRFToken)
		exec(`UPDATE sessions SET token_digest=$2, csrf_digest=$3 WHERE id=$1`, actor.ID, token[:], csrf[:])
		return actor, credentials
	}
	owner, browser := seedBrowser(authz.Owner)
	_, operator := seedBrowser(authz.Operator)
	tokens, err := apitoken.NewServiceWithRateLimit(pool, apitoken.RateLimit{Requests: 1000, Window: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	grant, err := tokens.Mint(ctx, owner, apitoken.MintInput{Name: "log proof", Scopes: []apitoken.Scope{apitoken.AgentOperations}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	repo := endpointlogstream.NewPostgresRepository(pool)
	service := endpointlogstream.New(repo, endpointlogstream.P1363Verifier{}, repo)
	sessions := auth.NewStore(pool)
	router, err := NewRouter(RouterConfig{
		ReleaseVersion: "test-release", Ready: endpointLogStreamOpenAPIReadiness{}, BrowserOrigin: "https://example.test", BrowserSessions: sessions,
		APITokens:              &APITokenRoutesConfig{Sessions: sessions, Service: tokens, ExpectedOrigin: "https://example.test"},
		AgentEndpointLogStream: &AgentEndpointLogStreamRoutesConfig{Authority: NewAgentSessionAuthorizer(pool), Service: service},
		OwnerEndpointLogStream: &OwnerEndpointLogStreamRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: "https://example.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	serve := func(req *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		return w
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := key.PublicKey.ECDH()
	if err != nil {
		t.Fatal(err)
	}
	seedDevice := func() ([]byte, string) {
		t.Helper()
		device := uuid.NewString()
		if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix)
			VALUES($1,$2,'test','active',clock_timestamp(),$3,'macos','/opt/homebrew')`, device, "endpoint log "+device, owner.UserID); err != nil {
			t.Fatalf("seed endpoint: %v", err)
		}
		token := seedAgentEndpointLogStreamSession(ctx, t, h, device, publicKey.Bytes())
		exec(`INSERT INTO endpoint_log_stream_configurations
			(device_id,state,retention_class,issued_at,expires_at,revision,configured_by_user_id,configured_at)
			VALUES($1,'enabled','diagnostic',clock_timestamp(),clock_timestamp()+interval '10 minutes',1,$2,clock_timestamp())`, device, owner.UserID)
		return token, device
	}
	upload := func(token []byte, batchID uuid.UUID, records []any, padding int) []byte {
		t.Helper()
		raw := signedEndpointLogHTTPFixture(t, key, batchID, records, false)
		raw = append(raw, bytes.Repeat([]byte{' '}, padding)...)
		req := httptest.NewRequest(http.MethodPost, "/agent/v1/endpoint-log-stream/batches", bytes.NewReader(gzipBytes(t, raw)))
		req.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Content-Encoding", "gzip")
		if w := serve(req); w.Code != http.StatusOK {
			t.Fatalf("seed signed history: status=%d", w.Code)
		}
		return raw
	}
	request := func(device string, from, to time.Time, selector string, credentials auth.SessionCredentials) *http.Request {
		path := "/api/v1/devices/" + device + "/endpoint-log-stream/records?from=" + from.Format(time.RFC3339Nano) + "&to=" + to.Format(time.RFC3339Nano) + selector
		return ownerLogRequestWithCredentials(http.MethodGet, path, nil, credentials.SessionToken, credentials.CSRFToken)
	}
	query := func(device string, from, to time.Time, selector string) *httptest.ResponseRecorder {
		return serve(request(device, from, to, selector, browser))
	}
	countAudit := func(device string) int {
		t.Helper()
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM endpoint_log_stream_audit_events WHERE device_id=$1 AND actor_user_id=$2 AND event='records-queried'`, device, owner.UserID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	attest := func(w *httptest.ResponseRecorder, status int) {
		t.Helper()
		if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("owner read status=%d cache=%q, want %d no-store", w.Code, w.Header().Get("Cache-Control"), status)
		}
		if status != http.StatusOK && bytes.Contains(w.Body.Bytes(), []byte(`"records"`)) {
			t.Fatal("refused exact read returned partial records")
		}
	}
	oldSchema := compileFrozenEndpointLogResponse(t)
	read := func(w *httptest.ResponseRecorder) endpointlogstream.QueryResult {
		t.Helper()
		attest(w, http.StatusOK)
		var document any
		if err := json.Unmarshal(w.Body.Bytes(), &document); err != nil {
			t.Fatal(err)
		}
		if err := oldSchema.Validate(document); err != nil {
			t.Fatalf("response rejected by pre-change V1 schema: %v", err)
		}
		var result endpointlogstream.QueryResult
		if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		return result
	}
	exact := func(w *httptest.ResponseRecorder, device string, times ...time.Time) {
		t.Helper()
		result := read(w)
		if result.Truncated || len(result.Records) != len(times) {
			t.Fatalf("exact result=%+v, want complete coarse projection at %+v", result, times)
		}
		for i, record := range result.Records {
			want := endpointlogstream.Record{DeviceID: device, OccurredAt: times[i], Component: "daemon", Event: "endpoint-update-poll-failed", Stage: "resolve", Cause: "invalid-response"}
			record.OccurredAt = record.OccurredAt.UTC()
			if record != want {
				t.Fatalf("exact record=%+v, want %+v", record, want)
			}
		}
	}
	const ct = "&cause=resolve-content-type"
	token, device := seedDevice()
	otherToken, other := seedDevice()
	start := time.Date(2026, 8, 1, 0, 0, 0, 0, time.UTC)
	end := start.Add(time.Minute)
	tie := start.Add(time.Second)
	late := tie.Add(time.Second)
	batch := uuid.New()
	raw := upload(token, batch, []any{
		ownerLogHistoryRecord(tie, "resolve", "resolve-content-type"),
		ownerLogHistoryRecord(tie, "resolve", "resolve-content-encoding"),
		ownerLogHistoryRecord(tie, "resolve", "invalid-response"),
		ownerLogHistoryRecord(tie.Add(999*time.Nanosecond), "resolve", "resolve-content-type"),
		ownerLogHistoryRecord(late, "resolve", "resolve-content-type"),
		ownerLogHistoryRecord(start, "resolve", "resolve-cache-control"),
		ownerLogHistoryRecord(end, "resolve", "resolve-cache-control"),
		ownerLogHistoryRecord(late, "resolve", "resolve-wire-contract"),
		ownerLogHistoryRecord(late, "session", "invalid-response"),
		ownerLogHistoryRecord(late, "resolve", "invalid-report"),
	}, 0)
	auditBatch := uuid.New()
	upload(otherToken, auditBatch, []any{ownerLogHistoryRecord(tie, "resolve", "resolve-content-type")}, 0)

	if broad, coarse, report := read(query(device, start, end, "")), read(query(device, start, end, "&cause=invalid-response&cause=invalid-report")), read(query(device, start, end, "&cause=invalid-report")); len(broad.Records) != 9 || len(coarse.Records) != 8 || len(report.Records) != 1 || report.Records[0].Cause != "invalid-report" {
		t.Fatalf("legacy responses changed: broad=%+v coarse=%+v invalid-report=%+v", broad, coarse, report)
	}
	// Expected red on the receiver-only base: legacy reads above work and the
	// signed evidence exists, but this first exact request gets 400.
	exact(query(device, start, end, ct), device, late, tie, tie)
	exact(query(device, start, end, "&cause=resolve-content-encoding"), device, tie)
	exact(query(device, start, end, "&cause=resolve-cache-control"), device, start)
	exact(query(device, start, end, "&cause=resolve-wire-contract&component=daemon&event=endpoint-update-poll-failed&stage=resolve"), device, late)
	exact(query(device, start, end, ct+"&event=daemon-started"), device)
	exact(query(device, start, end, ct+"&stage=session"), device)
	exact(query(device, start, end, ct+"&disposition=failed"), device)
	exact(query(other, start, end, "&cause=resolve-wire-contract"), other)
	exact(query(other, start, end, ct), other, tie)
	// An audit-class batch is outside evidence scope even when its bytes are
	// unreadable. This simulates class exclusion at the read boundary only.
	exec(`UPDATE endpoint_log_stream_batches SET retention_class='audit',payload='\x00' WHERE batch_id=$1`, auditBatch)
	exact(query(other, start, end, ct), other)

	for _, selector := range []string{"&cause=resolve-content", "&cause=resolve-unknown", ct + ct, "&cause=invalid-response" + ct, ct + "&cause=", ct + "&cause=%zz"} {
		attest(query(device, start, end, selector), http.StatusBadRequest)
	}
	before := countAudit(device)
	badCSRF := request(device, start, end, ct, browser)
	badCSRF.Header.Del("X-CSRF-Token")
	attest(serve(badCSRF), http.StatusUnauthorized)
	badCSRF.Header.Set("X-CSRF-Token", base64.RawURLEncoding.EncodeToString(operator.CSRFToken))
	attest(serve(badCSRF), http.StatusUnauthorized)
	attest(serve(request(device, start, end, ct, operator)), http.StatusForbidden)
	if countAudit(device) != before {
		t.Fatal("unauthorised read wrote a success audit")
	}
	agentRequest := func() *http.Request {
		r := request(device, start, end, ct, browser)
		r.Header.Del("Cookie")
		r.Header.Del("X-CSRF-Token")
		r.Header.Set("Authorization", "Bearer "+grant.Secret)
		return r
	}
	exact(serve(agentRequest()), device, late, tie, tie)
	var effects int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM api_token_audit_events a JOIN api_agent_resource_effects e ON e.use_event_id=a.id
		WHERE a.actor_token_id=$1 AND a.actor_user_id=$2 AND a.request_operation='GET /api/v1/devices/{deviceId}/endpoint-log-stream/records' AND e.resource_id=$3`, grant.Token.ID, owner.UserID, device).Scan(&effects); err != nil {
		t.Fatal(err)
	}
	if effects != 1 || countAudit(device) != before+1 {
		t.Fatalf("successful agent query audit delta=%d resource effects=%d", countAudit(device)-before, effects)
	}

	// Later expiry or disabling does not remove accepted evidence.
	exec(`UPDATE endpoint_log_stream_configurations SET issued_at=clock_timestamp()-interval '2 minutes',expires_at=clock_timestamp()-interval '1 minute' WHERE device_id=$1`, device)
	exact(query(device, start, end, ct), device, late, tie, tie)
	exec(`UPDATE endpoint_log_stream_configurations SET state='disabled' WHERE device_id=$1`, device)
	exact(query(device, start, end, ct), device, late, tie, tie)
	goodDigest := sha256.Sum256(raw)
	var retained, digest []byte
	if err := pool.QueryRow(ctx, `SELECT payload,batch_sha256 FROM endpoint_log_stream_batches WHERE batch_id=$1`, batch).Scan(&retained, &digest); err != nil || !bytes.Equal(retained, raw) || !bytes.Equal(digest, goodDigest[:]) {
		t.Fatal("retained evidence changed or is absent")
	}
	before = countAudit(device)
	// Corrupt one of several equivalent projections. The surviving duplicates
	// must not yield a partial hit, even though the signed bytes are fine.
	exec(`UPDATE endpoint_log_stream_records SET stage='session' WHERE ctid=(SELECT ctid FROM endpoint_log_stream_records
		WHERE device_id=$1 AND occurred_at=$2 AND cause='invalid-response' AND stage='resolve' LIMIT 1)`, device, tie)
	attest(query(device, start, end, ct), http.StatusServiceUnavailable)
	exec(`UPDATE endpoint_log_stream_records SET stage='resolve' WHERE device_id=$1 AND occurred_at=$2 AND stage='session'`, device, tie)
	// The FK alone does not bind the parent batch to the row's device.
	exec(`INSERT INTO endpoint_log_stream_records(batch_id,instance_id,device_id,occurred_at,component,event,stage,cause)
		SELECT id,instance_id,$2,$3,'daemon','endpoint-update-poll-failed','resolve','invalid-response' FROM endpoint_log_stream_batches WHERE batch_id=$1`, auditBatch, device, start)
	attest(query(device, start, end, ct), http.StatusServiceUnavailable)
	exec(`DELETE FROM endpoint_log_stream_records WHERE device_id=$1 AND batch_id=(SELECT id FROM endpoint_log_stream_batches WHERE batch_id=$2)`, device, auditBatch)
	exec(`UPDATE endpoint_log_stream_batches SET payload='\x00' WHERE batch_id=$1`, batch)
	attest(query(device, start, end, ct), http.StatusServiceUnavailable)
	bad := []byte(`{"unexpected":"fixture"}`)
	badDigest := sha256.Sum256(bad)
	exec(`UPDATE endpoint_log_stream_batches SET payload=$2,batch_sha256=$3 WHERE batch_id=$1`, batch, bad, badDigest[:])
	attest(query(device, start, end, ct), http.StatusServiceUnavailable)
	exec(`UPDATE endpoint_log_stream_batches SET payload=$2,batch_sha256=$3 WHERE batch_id=$1`, batch, raw, goodDigest[:])
	exec(`ALTER TABLE endpoint_log_stream_audit_events ADD CONSTRAINT refuse_test_read CHECK (event <> 'records-queried') NOT VALID`)
	attest(query(device, start, end, ct), http.StatusServiceUnavailable)
	attest(serve(agentRequest()), http.StatusServiceUnavailable)
	exec(`ALTER TABLE endpoint_log_stream_audit_events DROP CONSTRAINT refuse_test_read`)
	if err := tokens.Revoke(ctx, owner, grant.Token.ID); err != nil {
		t.Fatal(err)
	}
	attest(serve(agentRequest()), http.StatusUnauthorized)
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM api_agent_resource_effects e JOIN api_token_audit_events a ON a.id=e.use_event_id WHERE a.actor_token_id=$1`, grant.Token.ID).Scan(&effects); err != nil || effects != 1 || countAudit(device) != before {
		t.Fatal("refused reads committed a success audit or agent resource effect")
	}
	exact(query(device, start, end, ct), device, late, tie, tie)

	// Sufficient newer unrelated rows hide a proven older match from a bounded
	// prefix. The exact read must refuse; the legacy broad read still truncates.
	exec(`INSERT INTO endpoint_log_stream_records(batch_id,instance_id,device_id,occurred_at,component,event)
		SELECT b.id,b.instance_id,b.device_id,$2,'daemon','daemon-started' FROM endpoint_log_stream_batches b CROSS JOIN generate_series(1,4096) WHERE b.batch_id=$1`, batch, late.Add(time.Second))
	before = countAudit(device)
	attest(query(device, start, end, ct), http.StatusServiceUnavailable)
	if countAudit(device) != before || !read(query(device, start, end, "")).Truncated {
		t.Fatal("exact prefix refusal wrote a success audit, or broad query stopped truncating")
	}
	exact(query(device, start, late.Add(time.Microsecond), ct), device, late, tie, tie)
	exec(`DELETE FROM endpoint_log_stream_batches WHERE batch_id=$1`, batch)
	before = countAudit(device)
	exact(query(device, start, end, ct), device)
	if countAudit(device) != before+1 {
		t.Fatal("completed empty query was not audited exactly once")
	}

	// Individually admitted bodies can exceed the budget together. Repeated
	// matching rows from a single body do not consume that body's size again.
	budgetToken, budgetDevice := seedDevice()
	clean := ownerLogHistoryRecord(tie, "resolve", "resolve-content-type")
	upload(budgetToken, uuid.New(), []any{clean, clean, clean, clean, clean}, 250_000)
	exact(query(budgetDevice, start, end, ct), budgetDevice, tie, tie, tie, tie, tie)
	for i := range 6 {
		at := late.Add(time.Duration(i) * time.Second)
		upload(budgetToken, uuid.New(), []any{ownerLogHistoryRecord(at, "resolve", "invalid-response")}, 250_000)
	}
	before = countAudit(budgetDevice)
	attest(query(budgetDevice, start, end, ct), http.StatusServiceUnavailable)
	if countAudit(budgetDevice) != before {
		t.Fatal("byte budget refusal wrote a success audit")
	}
	exact(query(budgetDevice, start, late, ct), budgetDevice, tie, tie, tie, tie, tie)
	exact(query(budgetDevice, late, late.Add(time.Second), ct), budgetDevice)
}

//go:embed testdata/endpoint-log-stream-v1-response-before-exact.json
var frozenEndpointLogResponse []byte

func compileFrozenEndpointLogResponse(t *testing.T) *jsonschema.Schema {
	t.Helper()
	var document any
	if err := json.Unmarshal(frozenEndpointLogResponse, &document); err != nil {
		t.Fatal(err)
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	const location = "https://example.test/frozen-endpoint-log-v1.json"
	if err := compiler.AddResource(location, document); err != nil {
		t.Fatal(err)
	}
	schema, err := compiler.Compile(location)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{`"cause":"resolve-content-type"`, `"cause":"invalid-response","extra":true`} {
		value := `{"truncated":false,"records":[{"deviceId":"4d90e775-02e6-4d91-b69f-a554733c067e","occurredAt":"2026-08-01T00:00:00Z","component":"daemon","event":"endpoint-update-poll-failed",` + bad + `}]}`
		var incompatible any
		if err := json.Unmarshal([]byte(value), &incompatible); err != nil {
			t.Fatal(err)
		}
		if schema.Validate(incompatible) == nil {
			t.Fatal("pre-change V1 schema accepted an incompatible record")
		}
	}
	return schema
}

func ownerLogHistoryRecord(at time.Time, stage, cause string) map[string]any {
	attr := func(key, value string) map[string]any {
		return map[string]any{"key": key, "value": map[string]any{"stringValue": value}}
	}
	return map[string]any{
		"timeUnixNano": strconv.FormatInt(at.UnixNano(), 10), "severityNumber": 17, "severityText": "ERROR",
		"attributes": []any{attr("brewmdm.component", "daemon"), attr("brewmdm.event", "endpoint-update-poll-failed"), attr("brewmdm.stage", stage), attr("brewmdm.cause", cause)},
	}
}
