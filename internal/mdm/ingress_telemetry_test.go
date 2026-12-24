package mdm

import (
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
)

func TestDiscoveryRefusalTelemetry(t *testing.T) {
	handler, err := NewDiscoveryHandler(DiscoveryConfig{EnrollmentURL: "https://mdm.example.test/enrol", AnchorCertsURL: "https://mdm.example.test/anchors"})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct {
		method, path, cause string
		status              int
	}{
		{http.MethodGet, "/private-path-secret", "service-config-path-not-found", 404},
		{http.MethodGet, "/MDMServiceConfig?challenge=private-challenge-secret", "service-config-path-not-found", 404},
		{http.MethodPost, "/MDMServiceConfig", "service-config-method-not-allowed", 405},
	} {
		t.Run(f.cause+f.path, func(t *testing.T) {
			exports := obstest.NewCapture(t)
			r := httptest.NewRequest(f.method, f.path, nil)
			r.Header.Set("Mdm-Signature", "private-certificate-secret")
			r = r.WithContext(obs.WithLogger(r.Context(), obs.NewLogger(slog.LevelInfo)))
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, r)
			if response.Code != f.status {
				t.Fatalf("status=%d", response.Code)
			}
			exports.Refusal(t, "mdm-service-config", f.cause, f.status)
			obstest.AssertNoLeaks(t, exports.ExportedFields(t), []byte("private-path-secret"), []byte("private-challenge-secret"), []byte("private-certificate-secret"))
		})
	}
}
