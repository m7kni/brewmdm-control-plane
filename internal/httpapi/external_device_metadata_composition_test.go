package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/externaldevicemetadata"
	browserauth "github.com/m7kni/brewmdm-protocol/go/browserauth"
)

type externalMetadataCompositionSessions struct{}

func (externalMetadataCompositionSessions) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	return auth.Session{}, errors.New("unauthorized")
}

type externalMetadataCompositionService struct{}

func (externalMetadataCompositionService) ListProviderSummaries(context.Context, auth.Session) ([]externaldevicemetadata.ProviderSummary, error) {
	return []externaldevicemetadata.ProviderSummary{{ID: uuid.MustParse("11111111-1111-4111-8111-111111111111"), ProviderKind: externaldevicemetadata.ProviderKindMicrosoftIntuneGraph, Enabled: true, SecretReferenceConfigured: true}}, nil
}

func (externalMetadataCompositionService) ListExternalDevices(context.Context, auth.Session, uuid.UUID, string) (externaldevicemetadata.ExternalDevicePage, error) {
	return externaldevicemetadata.ExternalDevicePage{}, errors.New("must not be called")
}

type authorizedExternalMetadataCompositionSessions struct{}

func (authorizedExternalMetadataCompositionSessions) AuthorizeSession(context.Context, []byte, []byte, authz.SessionScope) (auth.Session, error) {
	return auth.Session{ID: uuid.NewString(), UserID: uuid.NewString(), Scope: authz.GeneralSession}, nil
}

func (externalMetadataCompositionService) ListUncorrelatedEndpoints(context.Context, auth.Session, uuid.UUID) (externaldevicemetadata.UncorrelatedEndpointPage, error) {
	return externaldevicemetadata.UncorrelatedEndpointPage{}, errors.New("must not be called")
}

func TestExternalMetadataProviderSummariesAreAuthenticatedAndSecretFree(t *testing.T) {
	t.Parallel()
	handler, err := ComposeExternalDeviceMetadataRoutes(http.NotFoundHandler(), ExternalDeviceMetadataRoutesConfig{
		Sessions:       authorizedExternalMetadataCompositionSessions{},
		Service:        externalMetadataCompositionService{},
		ExpectedOrigin: "https://control.example.test",
		ResponseBytes:  4096,
	})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, "/api/v1/external-device-metadata/providers", nil)
	session := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes)))
	csrf := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionCsrfTokenBytes)))
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-session", Value: session, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.AddCookie(&http.Cookie{Name: "__Host-brewmdm-csrf", Value: csrf, Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
	request.Header.Set("X-CSRF-Token", csrf)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	want := `{"providers":[{"id":"11111111-1111-4111-8111-111111111111","providerKind":"microsoft_intune_graph","enabled":true,"secretReferenceConfigured":true}]}`
	if response.Code != http.StatusOK || response.Body.String() != want {
		t.Fatalf("provider summaries = %d %q", response.Code, response.Body.String())
	}
	for _, forbidden := range []string{"secret://", "secretVersion", "tenantId", "clientId", "token"} {
		if bytes.Contains(response.Body.Bytes(), []byte(forbidden)) {
			t.Fatalf("provider summaries leaked %q", forbidden)
		}
	}
}

func (externalMetadataCompositionService) DeviceMetadata(context.Context, auth.Session, uuid.UUID, uuid.UUID) (externaldevicemetadata.DeviceMetadataView, error) {
	return externaldevicemetadata.DeviceMetadataView{}, errors.New("must not be called")
}

func TestComposeExternalDeviceMetadataRoutesPreservesBaseAndOwnsExternalPaths(t *testing.T) {
	t.Parallel()
	base := http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("X-Base-Handler", "true")
		writer.WriteHeader(http.StatusTeapot)
	})
	handler, err := ComposeExternalDeviceMetadataRoutes(base, ExternalDeviceMetadataRoutesConfig{
		Sessions:       externalMetadataCompositionSessions{},
		Service:        externalMetadataCompositionService{},
		ExpectedOrigin: "https://control.example.test",
		ResponseBytes:  4096,
	})
	if err != nil {
		t.Fatalf("ComposeExternalDeviceMetadataRoutes() error = %v", err)
	}

	baseRequest := httptest.NewRequest(http.MethodGet, "/existing", nil)
	baseResponse := httptest.NewRecorder()
	handler.ServeHTTP(baseResponse, baseRequest)
	if baseResponse.Code != http.StatusTeapot || baseResponse.Header().Get("X-Base-Handler") != "true" {
		t.Fatalf("base response = %d, header %q", baseResponse.Code, baseResponse.Header().Get("X-Base-Handler"))
	}

	externalRequest := httptest.NewRequest(http.MethodGet, "/api/v1/external-device-metadata/providers/11111111-1111-4111-8111-111111111111/devices", nil)
	externalRequest.Header.Set("Sec-Fetch-Site", "same-origin")
	externalRequest.Header.Set("Sec-Fetch-Mode", "cors")
	externalResponse := httptest.NewRecorder()
	handler.ServeHTTP(externalResponse, externalRequest)
	if externalResponse.Header().Get("X-Base-Handler") != "" || externalResponse.Code == http.StatusTeapot {
		t.Fatalf("external route fell through to base: status %d, header %q", externalResponse.Code, externalResponse.Header().Get("X-Base-Handler"))
	}
}
