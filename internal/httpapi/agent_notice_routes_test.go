package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/devicemessage"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
)

func privateAgentNoticeRouter(t *testing.T, service *agentNoticeFake) http.Handler {
	t.Helper()
	router := chi.NewRouter()
	if err := MountAgentNoticeRoutes(router, AgentNoticeRoutesConfig{Authority: &agentCatalogueAuthorityFake{}, Service: service}); err != nil {
		t.Fatal(err)
	}
	return router
}

func TestAgentNoticesStayDarkWithoutConfiguration(t *testing.T) {
	t.Parallel()
	config := fullManifestRouterConfig(t)
	config.CompanionNotices = nil
	router := composeFullManifestRouter(t, config)
	routes, ok := router.(chi.Routes)
	if !ok {
		t.Fatalf("production router is %T, not chi.Routes", router)
	}
	for _, path := range []string{agentNoticesQueryPath, agentNoticesReceiptsPath} {
		// A mounted handler can return 404 itself.
		if routes.Match(chi.NewRouteContext(), http.MethodPost, path) {
			t.Fatalf("production router matches POST %s", path)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, httptest.NewRequest(http.MethodPost, path, nil))
		if response.Code != http.StatusNotFound {
			t.Fatalf("production route %s returned %d, want not found", path, response.Code)
		}
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/api/v1/openapi.json", nil))
	if response.Code != http.StatusOK || bytes.Contains(response.Body.Bytes(), []byte("/agent/v1/notices/")) {
		t.Fatal("production OpenAPI unavailable or advertising uncommissioned notices")
	}
}

type agentNoticeFake struct {
	digest  endpoint.SessionTokenDigest
	uid     int64
	reports []devicemessage.ReceiptInput
	err     error
}

func (f *agentNoticeFake) Notices(_ context.Context, digest endpoint.SessionTokenDigest, uid int64) ([]byte, error) {
	f.digest, f.uid = digest, uid
	return []byte(`{"schemaVersion":1,"messages":[{"id":"message","title":"Synthetic notice"}],"messagesTruncated":false,"pendingChanges":{"osUpdateState":"known","osUpdates":[],"operations":[],"operationsTruncated":false}}`), f.err
}

func (f *agentNoticeFake) Report(_ context.Context, digest endpoint.SessionTokenDigest, input devicemessage.ReceiptInput) ([]byte, error) {
	f.digest = digest
	f.reports = append(f.reports, input)
	return []byte(`{"schemaVersion":1,"receipt":{"messageId":"` + input.MessageID + `","displayedAt":"2026-11-30T12:00:00Z","acknowledgedAt":null}}`), f.err
}

// The device session is the only authority: the body names a local user, a
// message and a closed event, never a device.
func TestAgentNoticeRoutes(t *testing.T) {
	t.Parallel()
	message := uuid.NewString()
	const user = `"localUser":{"kind":"local-macos-user","uid":501,"auditSessionId":7}`
	report := func(event string) string {
		return `{"schemaVersion":1,"messageId":"` + message + `","event":"` + event + `",` + user + `}`
	}
	send := func(service *agentNoticeFake, path, body, key string) (*httptest.ResponseRecorder, []byte) {
		router := privateAgentNoticeRouter(t, service)
		request, token := agentCatalogueRequest(http.MethodPost, path, []byte(body))
		if key != "" {
			request.Header.Set("Idempotency-Key", key)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		return response, token
	}
	service := &agentNoticeFake{}
	response, token := send(service, agentNoticesQueryPath, `{"schemaVersion":1,`+user+`}`, "")
	var read map[string]json.RawMessage
	if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &read) != nil || len(read) != 4 || string(read["schemaVersion"]) != "1" || string(read["messagesTruncated"]) != "false" ||
		!bytes.Contains(read["messages"], []byte("Synthetic notice")) || !bytes.Contains(read["pendingChanges"], []byte(`"osUpdateState":"known"`)) ||
		response.Header().Get("Cache-Control") != "no-store" || !bytes.Equal(service.digest, token) || service.uid != 501 {
		t.Fatalf("query = %d %s uid %d", response.Code, response.Body, service.uid)
	}
	for _, suffix := range []string{"?", "?ignored;value"} {
		service := &agentNoticeFake{}
		response, _ := send(service, agentNoticesQueryPath+suffix, `{"schemaVersion":1,`+user+`}`, "")
		if response.Code != http.StatusBadRequest || service.uid != 0 {
			t.Errorf("query with suffix %q = %d, want 400 without reading notices", suffix, response.Code)
		}
	}
	for _, event := range []string{devicemessage.EventDisplayed, devicemessage.EventAcknowledged} {
		if response, _ := send(service, agentNoticesReceiptsPath, report(event), ""); response.Code != http.StatusOK ||
			service.reports[len(service.reports)-1] != (devicemessage.ReceiptInput{MessageID: message, Event: event, LocalUID: 501}) {
			t.Fatalf("%s = %d %s saw %+v", event, response.Code, response.Body, service.reports)
		}
	}
	for name, body := range map[string]string{
		"an unknown event":       report("ignored"),
		"a caller-chosen device": `{"schemaVersion":1,"deviceId":"` + uuid.NewString() + `","messageId":"` + message + `","event":"displayed",` + user + `}`,
		"no local user":          `{"schemaVersion":1,"messageId":"` + message + `","event":"displayed"}`,
		"another version":        `{"schemaVersion":2,"messageId":"` + message + `","event":"displayed",` + user + `}`,
		"no message id":          `{"schemaVersion":1,"messageId":"1","event":"displayed",` + user + `}`,
	} {
		if response, _ := send(service, agentNoticesReceiptsPath, body, ""); response.Code != http.StatusBadRequest || len(service.reports) != 2 {
			t.Errorf("%s = %d, calls %d; want 400 before the service", name, response.Code, len(service.reports))
		}
	}
	signedAuditSession := &agentNoticeFake{}
	signed := `{"schemaVersion":1,"messageId":"` + message + `","event":"displayed","localUser":{"kind":"local-macos-user","uid":501,"auditSessionId":-0}}`
	if response, _ := send(signedAuditSession, agentNoticesReceiptsPath, signed, ""); response.Code != http.StatusBadRequest || len(signedAuditSession.reports) != 0 {
		t.Errorf("receipt with a signed audit session ID = %d, want 400 without reporting", response.Code)
	}
	if response, _ := send(service, agentNoticesReceiptsPath, report("displayed"), "1234567890abcdef"); response.Code != http.StatusBadRequest {
		t.Errorf("an Idempotency-Key = %d, want 400", response.Code)
	}
	quota, _ := send(&agentNoticeFake{err: devicemessage.ErrQuota}, agentNoticesReceiptsPath, report("displayed"), "")
	var failure struct {
		Error     string `json:"error"`
		Retryable *bool  `json:"retryable"`
	}
	if err := json.Unmarshal(quota.Body.Bytes(), &failure); err != nil || quota.Code != http.StatusConflict ||
		failure.Error != "invalid-state" || failure.Retryable == nil || *failure.Retryable {
		t.Errorf("receipt quota = %d %s, want non-retryable conflict", quota.Code, quota.Body)
	}
	for err, want := range map[error]int{devicemessage.ErrNotFound: 404, devicemessage.ErrForbidden: 401, devicemessage.ErrRetry: 503, errors.Join(devicemessage.ErrUnavailable, errors.New("cause")): 503} {
		for path, body := range map[string]string{agentNoticesReceiptsPath: report("displayed"), agentNoticesQueryPath: `{"schemaVersion":1,` + user + `}`} {
			if response, _ := send(&agentNoticeFake{err: err}, path, body, ""); response.Code != want {
				t.Errorf("%s %v = %d, want %d", path, err, response.Code, want)
			}
		}
	}
}
