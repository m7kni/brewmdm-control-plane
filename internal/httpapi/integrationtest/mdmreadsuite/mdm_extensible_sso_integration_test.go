package mdmreadsuite

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

// This crosses real HTTP, session/CSRF authority, the operator transaction and
// PostgreSQL. The composed identifier is Apple's generic schema example, not a
// claim about a provider's extension or supported authentication methods.
func TestMDMExtensibleSSOHTTPAuthoringAndAssignment(t *testing.T) {
	t.Parallel()
	h := startMDMDeclarationSyncHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	operator := seedDeclarationsReader(ctx, t, h, 0, "operator")
	additional := seedDeclarationsReader(ctx, t, h, 1, "operator")
	oldMac := seedDeclarationsReader(ctx, t, h, 2, "operator")
	phone := seedDeclarationsReader(ctx, t, h, 3, "operator")
	for _, identity := range []mountedSyncIdentity{operator, additional} {
		if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET os_version='27.0' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, identity.enrolment); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE mdm_devices SET operating_system='iOS', os_version='27.0', platform='ios', model_family='iPhone' WHERE device_channel_id=(SELECT device_channel_id FROM mdm_enrolments WHERE id=$1)`, phone.enrolment); err != nil {
		t.Fatal(err)
	}
	// A supervised Mac's user channel is legal for this declaration, but not
	// for the nested UseSharedDeviceKeys key (system scope only).
	userEnrolment := uuid.NewString()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_users(user_channel_id, device_channel_id) SELECT 'psso-http-user', device_channel_id FROM mdm_enrolments WHERE id=$1`, operator.enrolment); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id, normalised_id, device_channel_id, user_channel_id, enrolment_type, topic, push_magic, token_hex, enabled, token_update_tally, supervised) SELECT $1, device_channel_id || ':psso-http-user', device_channel_id, 'psso-http-user', 'user', topic, push_magic, token_hex, true, 1, true FROM mdm_enrolments WHERE id=$2`, userEnrolment, operator.enrolment); err != nil {
		t.Fatal(err)
	}
	service := declarative.NewOperatorService(h.ApplicationPool(), audit.NewPostgresAppender(), false)
	router := chi.NewRouter()
	if err := httpapi.MountMDMDeclarationRoutes(router, httpapi.MDMDeclarationRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Authority: service, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(router)
	defer server.Close()
	server.Client().Timeout = 15 * time.Second
	send := func(t *testing.T, path string, input any) (int, []byte) {
		t.Helper()
		raw, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		request := mountedSyncRequest(operator)
		request.URL, err = request.URL.Parse(server.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		request.RequestURI = ""
		request.Body = io.NopCloser(bytes.NewReader(raw))
		request.ContentLength = int64(len(raw))
		request.Header.Set("Idempotency-Key", "extensible-sso-http-"+time.Now().Format("150405.000000000"))
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := response.Body.Close(); err != nil {
				t.Error(err)
			}
		}()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		if response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("authoring response was cacheable")
		}
		return response.StatusCode, body
	}
	payload := func() map[string]any {
		return map[string]any{
			"ExtensionComposedIdentifier": "com.example.app.sso-extension (ABCD1234)", "Type": "Redirect", "URLs": []any{"https://login.example.com/"},
			"PlatformSSO": map[string]any{"AuthenticationMethod": "Password", "LoginFrequency": float64(3600), "Policies": map[string]any{"FileVault": []any{"RequireTouchID"}, "Login": []any{"RequireTouchIDOrWatch"}, "Unlock": []any{"RequireTouchID"}}, "WebAuthentication": map[string]any{"URLAllowList": []any{"login.example.com"}, "AllowPasswordSync": false}},
		}
	}
	save := func(t *testing.T, value map[string]any, target, declarationID string) (int, []byte) {
		t.Helper()
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		input := map[string]any{"class": "configuration", "type": "com.apple.configuration.extensible-sso", "identifier": "com.example.psso.http", "payload": base64.StdEncoding.EncodeToString(encoded), "enrolmentIds": []string{target}}
		if declarationID != "" {
			input["declarationId"] = declarationID
		}
		return send(t, "/api/v1/mdm/declarations", input)
	}
	counts := func(t *testing.T) [5]int {
		t.Helper()
		var result [5]int
		err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_declarations), (SELECT count(*) FROM mdm_declaration_revisions), (SELECT count(*) FROM mdm_declaration_assignments), (SELECT count(*) FROM mdm_declaration_operator_receipts), (SELECT count(*) FROM audit_events)`).Scan(&result[0], &result[1], &result[2], &result[3], &result[4])
		if err != nil {
			t.Fatal(err)
		}
		return result
	}
	status, body := save(t, payload(), operator.enrolment.String(), "")
	if status != http.StatusOK {
		t.Fatalf("valid authoring: status=%d body=%s", status, body)
	}
	var receipt struct {
		DeclarationID string `json:"declarationId"`
	}
	if err := json.Unmarshal(body, &receipt); err != nil || receipt.DeclarationID == "" {
		t.Fatalf("missing save identity: %s", body)
	}
	var stored []byte
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT payload FROM mdm_declaration_revisions WHERE declaration_id=$1`, receipt.DeclarationID).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	var roundTrip map[string]any
	if err := json.Unmarshal(stored, &roundTrip); err != nil {
		t.Fatal(err)
	}
	expected, _ := json.Marshal(payload())
	actual, _ := json.Marshal(roundTrip)
	if !bytes.Equal(expected, actual) {
		t.Fatalf("authored scalar policy arrays were not persisted intact: %s", stored)
	}
	before := counts(t)
	for _, target := range []string{additional.enrolment.String(), oldMac.enrolment.String(), phone.enrolment.String()} {
		status, body := send(t, "/api/v1/mdm/declarations/assignments", map[string]string{"declarationId": receipt.DeclarationID, "enrolmentId": target})
		want := http.StatusBadRequest
		if target == additional.enrolment.String() {
			want = http.StatusOK
		}
		if status != want {
			t.Errorf("assignment target %s: status=%d body=%s want=%d", target, status, body, want)
		}
	}
	after := counts(t)
	if after[2] != before[2]+1 {
		t.Fatalf("expected exactly one additional persisted assignment: before=%v after=%v", before, after)
	}
	// Nested target legality must also be enforced when adding a revision's
	// target; validating only the declaration root and PlatformSSO is insufficient.
	value := payload()
	value["PlatformSSO"].(map[string]any)["UseSharedDeviceKeys"] = true
	before = counts(t)
	status, body = save(t, value, userEnrolment, receipt.DeclarationID)
	if status != http.StatusBadRequest || counts(t) != before {
		t.Errorf("system-only nested key accepted for user scope: status=%d body=%s before=%v after=%v", status, body, before, counts(t))
	}
	for _, check := range []struct {
		name  string
		alter func(map[string]any)
	}{
		{"required root", func(p map[string]any) { delete(p, "ExtensionComposedIdentifier") }},
		{"root enum", func(p map[string]any) { p["Type"] = "Invalid" }},
		{"conditional redirect URLs", func(p map[string]any) { delete(p, "URLs") }},
		{"URL syntax", func(p map[string]any) { p["URLs"] = []any{"https://login.example.com/?query=not-allowed"} }},
		{"nested unknown", func(p map[string]any) { p["PlatformSSO"].(map[string]any)["UnknownPolicy"] = true }},
		{"scalar array not dictionary array", func(p map[string]any) {
			p["PlatformSSO"].(map[string]any)["Policies"].(map[string]any)["FileVault"] = []any{map[string]any{"policy": "RequireTouchID"}}
		}},
		{"nested scalar enum", func(p map[string]any) {
			p["PlatformSSO"].(map[string]any)["Policies"].(map[string]any)["Unlock"] = []any{"NotAnApplePolicy"}
		}},
		{"nested minimum", func(p map[string]any) { p["PlatformSSO"].(map[string]any)["LoginFrequency"] = float64(3599) }},
		{"huge integer", func(p map[string]any) { p["PlatformSSO"].(map[string]any)["LoginFrequency"] = float64(1e300) }},
		{"unsafe integer", func(p map[string]any) { p["PlatformSSO"].(map[string]any)["LoginFrequency"] = float64(1 << 53) }},
		{"negative unsafe integer", func(p map[string]any) {
			p["PlatformSSO"].(map[string]any)["Policies"].(map[string]any)["OfflineGracePeriod"] = float64(-1 << 53)
		}},
		{"nested scalar type", func(p map[string]any) {
			p["PlatformSSO"].(map[string]any)["WebAuthentication"].(map[string]any)["AllowPasswordSync"] = "false"
		}},
	} {
		t.Run(check.name, func(t *testing.T) {
			value := payload()
			check.alter(value)
			before := counts(t)
			status, body := save(t, value, operator.enrolment.String(), receipt.DeclarationID)
			if status != http.StatusBadRequest {
				t.Errorf("invalid revision status=%d body=%s want=400", status, body)
			}
			if after := counts(t); after != before {
				t.Errorf("refused revision wrote declaration/revision/assignment/receipt/audit: before=%v after=%v", before, after)
			}
		})
	}
}
