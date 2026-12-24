package mdmreadsuite

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
)

func TestFileVaultMissingStatusHTTPInvalidState(t *testing.T) {
	t.Parallel()
	_, token, csrf, h := productionSystemExtensionsEditorRouter(t, "owner")
	ctx := context.Background()
	validator, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	service, err := profiles.NewService(profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender()), validator)
	if err != nil {
		t.Fatal(err)
	}
	router, err := httpapi.NewRouter(httpapi.RouterConfig{ReleaseVersion: "filevault-resolution-test", Ready: mdmProfileOpenAPIReadiness{}, MDMProfiles: &httpapi.MDMProfileRoutesConfig{Sessions: auth.NewStore(h.ApplicationPool()), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, UploadBytes: 1 << 20, FileVaultPool: h.ApplicationPool(), FileVaultEscrowEnabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range []struct {
		name  string
		alter func(*http.Request)
		want  int
	}{
		{"fresh owner", nil, http.StatusConflict},
		{"no csrf", func(r *http.Request) { r.Header.Del("X-CSRF-Token") }, http.StatusUnauthorized},
		{"stale owner", func(_ *http.Request) {
			if _, err := h.ApplicationPool().Exec(ctx, `UPDATE sessions SET fresh_at=clock_timestamp()-interval '1 hour'`); err != nil {
				t.Fatal(err)
			}
		}, http.StatusForbidden},
	} {
		t.Run(candidate.name, func(t *testing.T) {
			request := ownerLogRequestWithCredentials(http.MethodPost, "/api/v1/mdm/filevault/devices/missing/anomalies/33333333-3333-4333-8333-333333333333/resolve", bytes.NewBufferString(`{"heldCount":0}`), token, csrf)
			request.Header.Set("Content-Type", "application/json")
			request.Header.Set("Origin", ownerEnrollmentTestOrigin)
			request.Header.Set("Sec-Fetch-Site", "same-origin")
			request.Header.Set("Sec-Fetch-Mode", "cors")
			if candidate.alter != nil {
				candidate.alter(request)
			}
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			if response.Code != candidate.want {
				t.Errorf("status=%d body=%s want=%d", response.Code, response.Body.String(), candidate.want)
			}
			if candidate.want == http.StatusConflict && (!strings.Contains(response.Body.String(), `"error":"invalid-state"`) || response.Header().Get("Cache-Control") != "no-store") {
				t.Errorf("invalid-state contract: headers=%v body=%s", response.Header(), response.Body.String())
			}
		})
	}
	var effects int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM mdm_filevault_prk_escrow)+(SELECT count(*) FROM audit_events)`).Scan(&effects); err != nil || effects != 0 {
		t.Fatalf("custody effects=%d err=%v", effects, err)
	}
}
