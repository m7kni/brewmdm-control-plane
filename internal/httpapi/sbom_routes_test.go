package httpapi

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/sbom"
)

type sbomSessionStub struct{ capabilities []authz.Capability }

func (stub *sbomSessionStub) AuthorizeReportRequest(_ *http.Request, capability authz.Capability) (auth.Session, error) {
	stub.capabilities = append(stub.capabilities, capability)
	return auth.Session{UserID: "7fa55824-4251-4bd9-99a8-e087c293e474", Scope: auth.GeneralSession}, nil
}

type sbomServiceStub struct {
	actor, artifactID string
	scope             sbom.Scope
	format            sbom.Format
}

func (stub *sbomServiceStub) Create(_ context.Context, actor string, scope sbom.Scope, format sbom.Format) (sbom.Artifact, error) {
	stub.actor, stub.scope, stub.format = actor, scope, format
	return sbomHTTPArtifact(), nil
}
func (stub *sbomServiceStub) Open(_ context.Context, actor, artifactID string) (sbom.Artifact, error) {
	stub.actor, stub.artifactID = actor, artifactID
	return sbomHTTPArtifact(), nil
}
func (stub *sbomServiceStub) ExportVerifierMetadata(_ context.Context, actor string) ([]byte, error) {
	stub.actor = actor
	return []byte(`{"schemaVersion":1}`), nil
}

func TestSBOMCreateAndDownloadRequireDedicatedCapability(t *testing.T) {
	t.Parallel()
	sessions, service := &sbomSessionStub{}, &sbomServiceStub{}
	router := chi.NewRouter()
	if err := MountSBOMRoutes(router, &SBOMRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: "https://console.example.test"}); err != nil {
		t.Fatal(err)
	}
	create := httptest.NewRequest(http.MethodPost, "/api/v1/sbom-artifacts", strings.NewReader(`{"format":"cyclonedx-1.7-json","scope":{"type":"fleet"}}`))
	create.Header.Set("Content-Type", "application/json")
	create.Header.Set("Origin", "https://console.example.test")
	create.Header.Set("Sec-Fetch-Site", "same-origin")
	create.Header.Set("Sec-Fetch-Mode", "cors")
	created := httptest.NewRecorder()
	router.ServeHTTP(created, create)
	if created.Code != http.StatusCreated || service.actor == "" || service.scope.Type != "fleet" || service.format != sbom.CycloneDX17JSON || created.Body.String() != "bundle" {
		t.Fatalf("create status=%d actor=%q scope=%+v format=%q body=%q", created.Code, service.actor, service.scope, service.format, created.Body.String())
	}
	download := httptest.NewRequest(http.MethodGet, "/api/v1/sbom-artifacts/11111111-1111-4111-8111-111111111111", nil)
	download.Header.Set("Sec-Fetch-Site", "same-origin")
	download.Header.Set("Sec-Fetch-Mode", "cors")
	downloaded := httptest.NewRecorder()
	router.ServeHTTP(downloaded, download)
	if downloaded.Code != http.StatusOK || service.artifactID != "11111111-1111-4111-8111-111111111111" || len(sessions.capabilities) != 2 || sessions.capabilities[0] != authz.SBOMExport || sessions.capabilities[1] != authz.SBOMExport {
		t.Fatalf("download status=%d id=%q capabilities=%v", downloaded.Code, service.artifactID, sessions.capabilities)
	}
}

func TestSBOMVerifierMetadataUsesSeparateCapability(t *testing.T) {
	t.Parallel()
	sessions, service := &sbomSessionStub{}, &sbomServiceStub{}
	router := chi.NewRouter()
	if err := MountSBOMRoutes(router, &SBOMRoutesConfig{Sessions: sessions, Service: service, ExpectedOrigin: "https://console.example.test"}); err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/sbom-verifier-metadata", nil)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusOK || len(sessions.capabilities) != 1 || sessions.capabilities[0] != authz.SBOMVerifierMetadata || response.Body.String() != `{"schemaVersion":1}` {
		t.Fatalf("status=%d capabilities=%v body=%s", response.Code, sessions.capabilities, response.Body.String())
	}
}

func sbomHTTPArtifact() sbom.Artifact {
	return sbom.Artifact{
		ID: "11111111-1111-4111-8111-111111111111", Content: []byte("bundle"), MaximumComponents: 10_000,
		DocumentSHA256: strings.Repeat("a", 64), BundleSHA256: strings.Repeat("b", 64),
		ExpiresAt: time.Date(2026, 8, 13, 22, 1, 2, 0, time.UTC),
	}
}
