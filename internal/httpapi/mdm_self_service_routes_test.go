package httpapi

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/pkgcatalogue"
)

type selfServiceRequestsService struct {
	MDMPackageCatalogueService
	cursors []string
	scopes  []pkgcatalogue.SelfServiceRequestScope
	err     error
}

func (s *selfServiceRequestsService) ReadSelfServiceRequests(_ context.Context, _ auth.Session, scope pkgcatalogue.SelfServiceRequestScope, cursor string) (pkgcatalogue.SelfServiceRequests, error) {
	s.scopes = append(s.scopes, scope)
	s.cursors = append(s.cursors, cursor)
	return pkgcatalogue.SelfServiceRequests{Items: []pkgcatalogue.SelfServiceRequest{}}, s.err
}

func (s *selfServiceRequestsService) ReadStoreRequests(ctx context.Context, session auth.Session, scope pkgcatalogue.SelfServiceRequestScope, cursor string) (pkgcatalogue.StoreSelfServiceRequests, error) {
	_, err := s.ReadSelfServiceRequests(ctx, session, scope, cursor)
	return pkgcatalogue.StoreSelfServiceRequests{Items: []pkgcatalogue.StoreSelfServiceRequest{}}, err
}

// Each requests list takes at most one cursor and one Mac, by device or
// enrolment, hands them to the service, and answers 400 for a cursor the
// service refuses.
func TestMDMSelfServiceRequestsTakeOneCursor(t *testing.T) {
	t.Parallel()
	mac := uuid.MustParse("11111111-1111-4111-8111-111111111111")
	for _, tc := range []struct {
		query      string
		err        error
		wantStatus int
		wantCursor string
		wantScope  pkgcatalogue.SelfServiceRequestScope
	}{
		{"", nil, http.StatusOK, "", pkgcatalogue.SelfServiceRequestScope{}},
		{"?cursor=abc_-1", nil, http.StatusOK, "abc_-1", pkgcatalogue.SelfServiceRequestScope{}},
		{"?cursor=abc", pkgcatalogue.ErrInvalid, http.StatusBadRequest, "abc", pkgcatalogue.SelfServiceRequestScope{}},
		{"?cursor=", nil, http.StatusBadRequest, "", pkgcatalogue.SelfServiceRequestScope{}},
		{"?", nil, http.StatusBadRequest, "", pkgcatalogue.SelfServiceRequestScope{}},
		{"?cursor=a&cursor=b", nil, http.StatusBadRequest, "", pkgcatalogue.SelfServiceRequestScope{}},
		{"?cursor=a&state=queued", nil, http.StatusBadRequest, "", pkgcatalogue.SelfServiceRequestScope{}},
		{"?after=a", nil, http.StatusBadRequest, "", pkgcatalogue.SelfServiceRequestScope{}},
		{"?deviceId=" + mac.String(), nil, http.StatusOK, "", pkgcatalogue.SelfServiceRequestScope{DeviceID: mac}},
		{"?enrolmentId=" + mac.String() + "&cursor=a", nil, http.StatusOK, "a", pkgcatalogue.SelfServiceRequestScope{EnrolmentID: mac}},
		{"?deviceId=", nil, http.StatusBadRequest, "", pkgcatalogue.SelfServiceRequestScope{}},
		{"?deviceId=not-an-id", nil, http.StatusBadRequest, "", pkgcatalogue.SelfServiceRequestScope{}},
		{"?deviceId=" + mac.String() + "&enrolmentId=" + mac.String(), nil, http.StatusBadRequest, "", pkgcatalogue.SelfServiceRequestScope{}},
		{"?deviceId=" + mac.String() + "&deviceId=" + mac.String(), nil, http.StatusBadRequest, "", pkgcatalogue.SelfServiceRequestScope{}},
		{"?&", nil, http.StatusBadRequest, "", pkgcatalogue.SelfServiceRequestScope{}},
	} {
		for _, path := range []string{mdmSelfServiceRequestsPath, mdmStoreRequestsPath} {
			service := &selfServiceRequestsService{err: tc.err}
			router := chi.NewRouter()
			if err := MountMDMPackageCatalogueRoutes(router, MDMPackageCatalogueRoutesConfig{Sessions: &catalogueRouteSessions{}, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
				t.Fatal(err)
			}
			request := ownerEnrollmentRequest(http.MethodGet, path+tc.query, "", bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
			request.Header.Del("Content-Type")
			request.Header.Del("Idempotency-Key")
			response := httptest.NewRecorder()
			router.ServeHTTP(response, request)
			reached := tc.wantStatus == http.StatusOK || tc.err != nil
			if response.Code != tc.wantStatus || (len(service.cursors) == 1) != reached || (reached && (service.cursors[0] != tc.wantCursor || service.scopes[0] != tc.wantScope)) {
				t.Errorf("%s%q = %d %s with cursors %q and scopes %v; want %d reaching the service %v", path, tc.query, response.Code, response.Body, service.cursors, service.scopes, tc.wantStatus, reached)
			}
		}
	}
}

func TestMDMSelfServiceRequestsOpenAPIPublishesTheCursor(t *testing.T) {
	t.Parallel()
	limits, err := adminapi.LimitsV1()
	if err != nil {
		t.Fatal(err)
	}
	document := map[string]any{"paths": map[string]any{}, "components": map[string]any{"schemas": map[string]any{}, "securitySchemes": map[string]any{}}}
	addMDMSelfServiceOpenAPI(document)
	get := document["paths"].(map[string]any)[mdmSelfServiceRequestsPath].(map[string]any)["get"].(map[string]any)
	var cursor map[string]any
	for _, parameter := range get["parameters"].([]map[string]any) {
		if parameter["name"] == "cursor" {
			cursor = parameter
		}
	}
	if cursor == nil || cursor["in"] != "query" || cursor["required"] != false || cursor["schema"].(map[string]any)["maxLength"] != limits.CursorUTF8Bytes {
		t.Fatalf("cursor parameter = %v", cursor)
	}
	page := document["components"].(map[string]any)["schemas"].(map[string]any)["MDMSelfServiceRequests"].(map[string]any)
	if next := page["properties"].(map[string]any)["nextCursor"].(map[string]any); next["maxLength"] != limits.CursorUTF8Bytes {
		t.Fatalf("nextCursor = %v", next)
	}
	if page["properties"].(map[string]any)["items"].(map[string]any)["maxItems"] != limits.PageItems {
		t.Fatalf("items = %v", page["properties"])
	}
}
