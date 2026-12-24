package httpapi

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointlogstream"
)

func TestLocalPackageCommandAudit(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	h := startAPITokenHarness(t)
	pool := h.ApplicationPool()
	owner := seedAPITokenBrowserSession(ctx, t, h, authz.Owner)
	seedBrowser := func(role authz.Role) auth.SessionCredentials {
		t.Helper()
		session := seedAPITokenBrowserSession(ctx, t, h, role)
		credentials, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		token := ownerEndpointLogSecretDigest("brewmdm.session-token/v1", credentials.SessionToken)
		csrf := ownerEndpointLogSecretDigest("brewmdm.session-csrf/v1", credentials.CSRFToken)
		if _, err := h.AdminPool().Exec(ctx, `UPDATE sessions SET token_digest=$2, csrf_digest=$3 WHERE id=$1`, session.ID, token[:], csrf[:]); err != nil {
			t.Fatal(err)
		}
		return credentials
	}
	auditor, operator := seedBrowser(authz.Auditor), seedBrowser(authz.Operator)
	repo := endpointlogstream.NewPostgresRepository(pool)
	service := endpointlogstream.New(repo, endpointlogstream.P1363Verifier{}, repo)
	timeline, err := auditexport.NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := NewReportBrowserSessions(auth.NewStore(pool), pool)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountAgentEndpointLogStreamRoutes(router, AgentEndpointLogStreamRoutesConfig{Authority: NewAgentSessionAuthorizer(pool), Service: service}); err != nil {
		t.Fatal(err)
	}
	if err := MountAuditExportRoutes(router, &AuditExportRoutesConfig{Sessions: sessions, Service: timeline, ExpectedOrigin: ownerOperationTestOrigin}); err != nil {
		t.Fatal(err)
	}
	seedDevice := func() (*ecdsa.PrivateKey, []byte, string) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		public, err := key.PublicKey.ECDH()
		if err != nil {
			t.Fatal(err)
		}
		// The shared device helper uses the minimal stream schema, which does
		// not require the full schema's platform binding or approval provenance.
		device := uuid.NewString()
		if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints
			(id,name,endpoint_update_variant,status,created_at,enrollment_approval_source,enrollment_approving_owner_user_id,platform,homebrew_prefix)
			VALUES($1,$2,'test','active',clock_timestamp(),'interactive',$3,'macos','/opt/homebrew')`, device, "command audit fixture "+device, owner.UserID); err != nil {
			t.Fatalf("seed approved Mac endpoint: %v", err)
		}
		token := seedAgentEndpointLogStreamSession(ctx, t, h, device, public.Bytes())
		if _, err := h.AdminPool().Exec(ctx, `INSERT INTO endpoint_log_stream_configurations
			(device_id,state,retention_class,issued_at,expires_at,revision,configured_by_user_id,configured_at)
			VALUES($1,'enabled','diagnostic',clock_timestamp(),clock_timestamp()+interval '10 minutes',1,$2,clock_timestamp())`, device, owner.UserID); err != nil {
			t.Fatalf("enable stream for fixture endpoint: %v", err)
		}
		return key, token, device
	}
	key, token, device := seedDevice()
	_, otherToken, otherDevice := seedDevice()
	send := func(token, raw []byte) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequestWithContext(ctx, http.MethodPost, "/agent/v1/endpoint-log-stream/batches", bytes.NewReader(gzipBytes(t, raw)))
		request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Content-Encoding", "gzip")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response
	}
	attr := func(k, v string) map[string]any {
		return map[string]any{"key": k, "value": map[string]any{"stringValue": v}}
	}
	record := func(kind, disposition, stage string) map[string]any {
		attributes := []any{attr("brewmdm.component", "containment"), attr("brewmdm.event", "containment-terminal")}
		if stage != "" {
			attributes = append(attributes, attr("brewmdm.stage", stage))
		}
		attributes = append(attributes, attr("brewmdm.disposition", disposition))
		if kind != "" {
			attributes = append(attributes, attr("brewmdm.local-command", kind))
		}
		return map[string]any{"timeUnixNano": "1785542400000000000", "severityNumber": 9, "severityText": "INFO", "attributes": attributes}
	}
	batch := signedEndpointLogHTTPFixture(t, key, uuid.New(), []any{
		record("update", "executed-contained", ""),
		record("upgrade-all", "completed", ""),
		record("install", "denied", "admission"),
		record("", "executed-contained", ""), // Untagged containment is not a local command.
	}, false)
	accept := func(expected string) string {
		t.Helper()
		response := send(token, batch)
		if response.Code != http.StatusOK {
			t.Fatalf("signed local command batch: HTTP %d, want 200", response.Code)
		}
		var receipt struct {
			Disposition string `json:"disposition"`
			ID          string `json:"streamReceiptId"`
		}
		if err := json.NewDecoder(response.Body).Decode(&receipt); err != nil || receipt.Disposition != expected || receipt.ID == "" {
			t.Fatalf("missing %s receipt: %v", expected, err)
		}
		return receipt.ID
	}
	if first, repeat := accept("accepted"), accept("replayed"); first != repeat {
		t.Fatal("exact retry returned a different receipt")
	}
	if response := send(otherToken, batch); response.Code != http.StatusBadRequest {
		t.Fatalf("cross-device batch: HTTP %d, want 400", response.Code)
	}

	const sentinel = "fixture-private-marker"
	badSeverity := record("update", "executed-contained", "")
	badSeverity["severityNumber"], badSeverity["severityText"] = 17, "ERROR"
	badComponent := record("update", "executed-contained", "")
	badComponent["attributes"].([]any)[0] = attr("brewmdm.component", "daemon")
	extra := record("update", "executed-contained", "")
	extra["attributes"] = append(extra["attributes"].([]any), attr("brewmdm.stdout", sentinel))
	duplicate := record("update", "executed-contained", "")
	duplicate["attributes"] = append(duplicate["attributes"].([]any), attr("brewmdm.local-command", "update"))
	for name, invalid := range map[string]map[string]any{
		"wrong severity":         badSeverity,
		"wrong component":        badComponent,
		"denial without stage":   record("install", "denied", ""),
		"denial at wrong stage":  record("install", "denied", "session"),
		"completion for update":  record("update", "completed", ""),
		"unlisted disposition":   record("update", "failed", ""),
		"unlisted command":       record(sentinel, "executed-contained", ""),
		"extra attribute":        extra,
		"duplicate command kind": duplicate,
	} {
		t.Run(name, func(t *testing.T) {
			response := send(token, signedEndpointLogHTTPFixture(t, key, uuid.New(), []any{
				record("update", "executed-contained", ""), invalid,
			}, false))
			if response.Code != http.StatusBadRequest || bytes.Contains(response.Body.Bytes(), []byte(sentinel)) {
				t.Fatalf("invalid batch not refused and redacted: HTTP %d", response.Code)
			}
		})
	}
	var stored int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM endpoint_log_stream_batches WHERE device_id IN ($1,$2)`, device, otherDevice).Scan(&stored); err != nil || stored != 1 {
		t.Fatalf("expected only the accepted batch to be stored: count=%d, error=%v", stored, err)
	}
	const eventType = "package.local-command.outcome"
	get := func(credentials auth.SessionCredentials, device string) *httptest.ResponseRecorder {
		filters := url.Values{"eventNames": {eventType}, "device": {device}}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, ownerOperationRequest(http.MethodGet, "/api/v1/audit-events/timeline?"+filters.Encode(), "", credentials.SessionToken, credentials.CSRFToken).WithContext(ctx))
		return response
	}
	if response := get(operator, device); response.Code != http.StatusUnauthorized {
		t.Fatalf("operator without audit.read: HTTP %d, want 401", response.Code)
	}
	type evidence struct {
		CommandKind string `json:"commandKind"`
		Disposition string `json:"disposition"`
	}
	type row struct {
		EventType     string          `json:"eventType"`
		ActorUserID   *string         `json:"actorUserId"`
		ActorDeviceID *string         `json:"actorDeviceId"`
		SubjectID     *string         `json:"subjectId"`
		Outcome       evidence        `json:"localCommandOutcome"`
		Raw           json.RawMessage `json:"data"`
	}
	read := func(device string) []row {
		t.Helper()
		response := get(auditor, device)
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || bytes.Contains(response.Body.Bytes(), []byte(sentinel)) {
			t.Fatalf("audit timeline not visible and redacted: HTTP %d", response.Code)
		}
		var page struct{ Items []row }
		if err := json.NewDecoder(response.Body).Decode(&page); err != nil {
			t.Fatal(err)
		}
		return page.Items
	}
	if entries := read(otherDevice); len(entries) != 0 {
		t.Fatal("different device received local command audit evidence")
	}
	want := map[string]string{"update": "executed-contained", "upgrade-all": "completed", "install": "denied"}
	for _, item := range read(device) {
		if item.EventType != eventType || item.ActorUserID != nil || item.ActorDeviceID == nil || *item.ActorDeviceID != device ||
			item.SubjectID == nil || *item.SubjectID != device || len(item.Raw) != 0 {
			t.Fatal("timeline returned misattributed or raw command evidence")
		}
		if disposition, ok := want[item.Outcome.CommandKind]; !ok || item.Outcome.Disposition != disposition {
			t.Fatal("timeline returned unexpected or duplicate command evidence")
		}
		delete(want, item.Outcome.CommandKind)
	}
	if len(want) != 0 {
		t.Fatal("timeline omitted local command evidence")
	}
}
