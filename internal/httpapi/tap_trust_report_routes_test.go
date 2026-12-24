package httpapi

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
)

type tapTrustReportService struct {
	calls   int
	receipt policy.TapTrustReportReceipt
	err     error
}

func (s *tapTrustReportService) AcceptTapTrustReport(context.Context, endpoint.SessionTokenDigest, []byte) (policy.TapTrustReportReceipt, error) {
	s.calls++
	return s.receipt, s.err
}

func TestTapTrustReportRouteMapsEachOutcome(t *testing.T) {
	t.Parallel()
	committed := policy.TapTrustReportReceipt{Status: "committed", ReceivedAt: time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)}
	token := sha256.Sum256([]byte("tap-trust-report"))
	for _, test := range []struct {
		name      string
		body      string
		change    func(*http.Request)
		authority error
		receipt   policy.TapTrustReportReceipt
		err       error
		status    int
		calls     int
	}{
		{name: "committed", receipt: committed, status: http.StatusOK, calls: 1},
		{name: "replayed", receipt: policy.TapTrustReportReceipt{Status: "replayed", ReceivedAt: committed.ReceivedAt}, status: http.StatusOK, calls: 1},
		{name: "unknown status", receipt: policy.TapTrustReportReceipt{Status: "stored"}, status: http.StatusServiceUnavailable, calls: 1},
		{name: "invalid", err: policy.ErrTapTrustReportInvalid, status: http.StatusBadRequest, calls: 1},
		{name: "unpaired", err: policy.ErrPolicyUnauthorized, status: http.StatusUnauthorized, calls: 1},
		{name: "superseded", err: policy.ErrTapTrustReportConflict, status: http.StatusConflict, calls: 1},
		{name: "unavailable", err: errors.New("database"), status: http.StatusServiceUnavailable, calls: 1},
		{name: "expired session", authority: ErrAgentSessionUnauthorized, status: http.StatusUnauthorized},
		{name: "no bearer", change: func(r *http.Request) { r.Header.Del("Authorization") }, status: http.StatusUnauthorized},
		{name: "encoded body", change: func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }, status: http.StatusBadRequest},
		{name: "query", change: func(r *http.Request) { r.URL.RawQuery = "force=1" }, status: http.StatusBadRequest},
		{name: "oversized", body: strings.Repeat(" ", int(tapTrustReportBytes)+1), status: http.StatusBadRequest},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			service := &tapTrustReportService{receipt: test.receipt, err: test.err}
			router := chi.NewRouter()
			if err := MountTapTrustReportRoutes(router, TapTrustReportRoutesConfig{Authority: versionLockReceiptAuthority{err: test.authority}, Service: service}); err != nil {
				t.Fatal(err)
			}
			body := test.body
			if body == "" {
				body = "{}"
			}
			request := httptest.NewRequest(http.MethodPost, tapTrustReportPath, strings.NewReader(body))
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Authorization", "Bearer "+base64.RawURLEncoding.EncodeToString(token[:]))
			if test.change != nil {
				test.change(request)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != test.status || service.calls != test.calls {
				t.Fatalf("status = %d after %d calls, want %d after %d", response.Code, service.calls, test.status, test.calls)
			}
		})
	}
}

func TestTapTrustReportOpenAPIIsClosed(t *testing.T) {
	t.Parallel()
	document := foundationOpenAPI(false, false, false, false, false, false, false, false, false, false, false, false)
	addTapTrustReportOpenAPI(document)
	_, schemas := openAPIComponents(document)
	report := schemas["TapTrustApplicationReportV2"].(map[string]any)
	if report["additionalProperties"] != false || report["properties"].(map[string]any)["policyIdentity"].(map[string]any)["additionalProperties"] != false {
		t.Fatalf("report schema is open: %#v", report)
	}
}
