package retention

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
	limits "github.com/m7kni/brewmdm-protocol/go/maintenance"
)

func TestRuntimePolicyHTTPReturnsAndUpdatesTheClosedOwnerPolicy(t *testing.T) {
	ownerID := uuid.New()
	sessionID := uuid.New()
	current := ProtocolRuntimePolicy()
	policy := &recordingRuntimePolicyHTTP{current: current}
	router := chi.NewRouter()
	if err := MountRuntimePolicyHTTPRoutes(router, RuntimePolicyHTTPConfig{
		Sessions: runtimePolicyHTTPSessions{session: RuntimePolicyBrowserSession{ID: sessionID.String(), UserID: ownerID.String()}},
		Policy:   policy, ExpectedOrigin: "https://brewmdm.example.test",
	}); err != nil {
		t.Fatalf("MountRuntimePolicyHTTPRoutes() error = %v", err)
	}

	read := runtimePolicyHTTPRequest(http.MethodGet, "/api/v1/retention/policy", "", false)
	readRecorder := httptest.NewRecorder()
	router.ServeHTTP(readRecorder, read)
	wantRead, _ := json.Marshal(map[string]RuntimePolicy{"policy": current})
	if readRecorder.Code != http.StatusOK || strings.TrimSpace(readRecorder.Body.String()) != string(wantRead) {
		t.Fatalf("GET response = %d %s", readRecorder.Code, readRecorder.Body.String())
	}
	if policy.readOwnerID != ownerID.String() || policy.readSessionID != sessionID.String() {
		t.Fatalf("GET authority = %s/%s", policy.readOwnerID, policy.readSessionID)
	}

	preview := runtimePolicyHTTPRequest(http.MethodGet, "/api/v1/retention/preview", "", false)
	previewRecorder := httptest.NewRecorder()
	router.ServeHTTP(previewRecorder, preview)
	wantPreview, _ := json.Marshal(RetentionPreview{Policy: current, Items: []RetentionPreviewItem{}})
	if previewRecorder.Code != http.StatusOK || strings.TrimSpace(previewRecorder.Body.String()) != string(wantPreview) {
		t.Fatalf("GET preview response = %d %s", previewRecorder.Code, previewRecorder.Body.String())
	}

	body := fmt.Sprintf(`{"expectedRevision":1,"rawEvidenceRetentionDays":%d,"historyRetentionDays":%d,"maintenanceCadenceSeconds":%d,"maintenanceBatchSize":%d}`,
		limits.RetentionMaintenanceV1RetentionConfigurationMinimumDays,
		limits.RetentionMaintenanceV1RetentionConfigurationMaximumDays,
		limits.RetentionMaintenanceV1MaintenanceCadenceMinimumSeconds,
		limits.RetentionMaintenanceV1MaintenanceBatchSizeMaximum)
	update := runtimePolicyHTTPRequest(http.MethodPost, "/api/v1/retention/policy", body, true)
	update.Header.Set("Idempotency-Key", "retention-policy-key")
	updateRecorder := httptest.NewRecorder()
	router.ServeHTTP(updateRecorder, update)
	wantUpdate, _ := json.Marshal(RuntimePolicyUpdateResult{Status: RuntimePolicyUpdated, Policy: RuntimePolicy{
		RawEvidenceRetentionDays:  limits.RetentionMaintenanceV1RetentionConfigurationMinimumDays,
		HistoryRetentionDays:      limits.RetentionMaintenanceV1RetentionConfigurationMaximumDays,
		MaintenanceCadenceSeconds: limits.RetentionMaintenanceV1MaintenanceCadenceMinimumSeconds,
		MaintenanceBatchSize:      limits.RetentionMaintenanceV1MaintenanceBatchSizeMaximum,
		Revision:                  2,
	}})
	if updateRecorder.Code != http.StatusOK || strings.TrimSpace(updateRecorder.Body.String()) != string(wantUpdate) {
		t.Fatalf("POST response = %d %s", updateRecorder.Code, updateRecorder.Body.String())
	}
	if policy.update.ownerUserID != ownerID || policy.update.sessionID != sessionID || policy.update.idempotencyKey != "retention-policy-key" || policy.update.expectedRevision != 1 {
		t.Fatalf("POST request = %#v", policy.update)
	}
}

func TestRuntimePolicyHTTPRejectsDuplicateFieldsAndOutOfProtocolBounds(t *testing.T) {
	router := chi.NewRouter()
	policy := &recordingRuntimePolicyHTTP{current: ProtocolRuntimePolicy()}
	if err := MountRuntimePolicyHTTPRoutes(router, RuntimePolicyHTTPConfig{
		Sessions: runtimePolicyHTTPSessions{session: RuntimePolicyBrowserSession{ID: uuid.NewString(), UserID: uuid.NewString()}},
		Policy:   policy, ExpectedOrigin: "https://brewmdm.example.test",
	}); err != nil {
		t.Fatalf("mount routes: %v", err)
	}
	tests := []string{
		fmt.Sprintf(`{"expectedRevision":1,"expectedRevision":1,"rawEvidenceRetentionDays":%d,"historyRetentionDays":%d,"maintenanceCadenceSeconds":%d,"maintenanceBatchSize":%d}`,
			limits.RetentionMaintenanceV1RetentionConfigurationMinimumDays, limits.RetentionMaintenanceV1CompactedHistoryDefaultRetentionDays,
			limits.RetentionMaintenanceV1MaintenanceCadenceMinimumSeconds, limits.RetentionMaintenanceV1MaintenanceBatchSizeMinimum),
		fmt.Sprintf(`{"expectedRevision":1,"rawEvidenceRetentionDays":%d,"historyRetentionDays":%d,"maintenanceCadenceSeconds":%d,"maintenanceBatchSize":%d}`,
			limits.RetentionMaintenanceV1CompactedHistoryDefaultRetentionDays, limits.RetentionMaintenanceV1CompactedHistoryDefaultRetentionDays,
			limits.RetentionMaintenanceV1MaintenanceCadenceMinimumSeconds, limits.RetentionMaintenanceV1MaintenanceBatchSizeMinimum),
		fmt.Sprintf(`{"expectedRevision":1,"rawEvidenceRetentionDays":%d,"historyRetentionDays":%d,"maintenanceCadenceSeconds":%d,"maintenanceBatchSize":%d}`,
			limits.RetentionMaintenanceV1RetentionConfigurationMinimumDays, limits.RetentionMaintenanceV1CompactedHistoryDefaultRetentionDays,
			limits.RetentionMaintenanceV1MaintenanceCadenceMaximumSeconds+1, limits.RetentionMaintenanceV1MaintenanceBatchSizeMinimum),
		fmt.Sprintf(`{"expectedRevision":1,"rawEvidenceRetentionDays":%d,"historyRetentionDays":%d,"maintenanceCadenceSeconds":%d,"maintenanceBatchSize":%d}`,
			limits.RetentionMaintenanceV1RetentionConfigurationMinimumDays, limits.RetentionMaintenanceV1CompactedHistoryDefaultRetentionDays,
			limits.RetentionMaintenanceV1MaintenanceCadenceMinimumSeconds, limits.RetentionMaintenanceV1MaintenanceBatchSizeMaximum+1),
		fmt.Sprintf(`{"expectedRevision":1,"rawEvidenceRetentionDays":%d,"historyRetentionDays":%d,"maintenanceCadenceSeconds":%d,"maintenanceBatchSize":%d,"extra":1}`,
			limits.RetentionMaintenanceV1RetentionConfigurationMinimumDays, limits.RetentionMaintenanceV1CompactedHistoryDefaultRetentionDays,
			limits.RetentionMaintenanceV1MaintenanceCadenceMinimumSeconds, limits.RetentionMaintenanceV1MaintenanceBatchSizeMinimum),
	}
	for _, body := range tests {
		request := runtimePolicyHTTPRequest(http.MethodPost, "/api/v1/retention/policy", body, true)
		request.Header.Set("Idempotency-Key", "retention-policy-key")
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, request)
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("body %s response = %d %s", body, recorder.Code, recorder.Body.String())
		}
	}
	if policy.update.ownerUserID != uuid.Nil {
		t.Fatalf("invalid request reached policy service: %#v", policy.update)
	}
}

// A session the server could not check is not a sign-out: only a refusal answers 401.
func TestRuntimePolicyHTTPAnswersUnavailableWhenASessionCannotBeChecked(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"refused session", auth.ErrSessionUnavailable, http.StatusUnauthorized},
		{"session store away", errors.New("database is away"), http.StatusServiceUnavailable},
	} {
		router := chi.NewRouter()
		if err := MountRuntimePolicyHTTPRoutes(router, RuntimePolicyHTTPConfig{
			Sessions: runtimePolicyHTTPSessions{err: tc.err},
			Policy:   &recordingRuntimePolicyHTTP{current: ProtocolRuntimePolicy()}, ExpectedOrigin: "https://brewmdm.example.test",
		}); err != nil {
			t.Fatalf("mount routes: %v", err)
		}
		update := runtimePolicyHTTPRequest(http.MethodPost, "/api/v1/retention/policy", "{}", true)
		update.Header.Set("Idempotency-Key", "retention-policy-key")
		for _, request := range []*http.Request{
			runtimePolicyHTTPRequest(http.MethodGet, "/api/v1/retention/policy", "", false),
			runtimePolicyHTTPRequest(http.MethodGet, "/api/v1/retention/preview", "", false),
			update,
		} {
			recorder := httptest.NewRecorder()
			router.ServeHTTP(recorder, request)
			if recorder.Code != tc.want {
				t.Errorf("%s: %s %s = %d %s, want %d", tc.name, request.Method, request.URL.Path, recorder.Code, recorder.Body.String(), tc.want)
			}
		}
	}
}

type runtimePolicyHTTPSessions struct {
	session RuntimePolicyBrowserSession
	err     error
}

func (sessions runtimePolicyHTTPSessions) AuthorizeRuntimePolicySession(context.Context, []byte, []byte) (RuntimePolicyBrowserSession, error) {
	return sessions.session, sessions.err
}

type recordingRuntimePolicyHTTP struct {
	current                    RuntimePolicy
	readOwnerID, readSessionID string
	update                     RuntimePolicyUpdateRequest
}

func (service *recordingRuntimePolicyHTTP) ReadForOwner(_ context.Context, ownerUserID, sessionID string) (RuntimePolicy, error) {
	service.readOwnerID, service.readSessionID = ownerUserID, sessionID
	return service.current, nil
}

func (service *recordingRuntimePolicyHTTP) PreviewForOwner(_ context.Context, ownerUserID, sessionID string) (RetentionPreview, error) {
	service.readOwnerID, service.readSessionID = ownerUserID, sessionID
	return RetentionPreview{Policy: service.current, Items: []RetentionPreviewItem{}}, nil
}

func (service *recordingRuntimePolicyHTTP) Update(_ context.Context, request RuntimePolicyUpdateRequest) (RuntimePolicyUpdateResult, error) {
	service.update = request
	next := RuntimePolicy{
		RawEvidenceRetentionDays: request.selection.RawEvidenceRetentionDays, HistoryRetentionDays: request.selection.HistoryRetentionDays,
		MaintenanceCadenceSeconds: request.selection.MaintenanceCadenceSeconds, MaintenanceBatchSize: request.selection.MaintenanceBatchSize,
		Revision: request.expectedRevision + 1,
	}
	return RuntimePolicyUpdateResult{Status: RuntimePolicyUpdated, Policy: next}, nil
}

func runtimePolicyHTTPRequest(method, target, body string, mutation bool) *http.Request {
	request := httptest.NewRequest(method, target, bytes.NewBufferString(body))
	session := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)))
	csrf := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{2}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: session, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- the CSRF double-submit cookie must remain browser-readable.
	request.Header.Set("X-CSRF-Token", csrf)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	if mutation {
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", "https://brewmdm.example.test")
	}
	return request
}
