package httpapi

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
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
		{"?search=Studio+Mac", nil, http.StatusOK, "", pkgcatalogue.SelfServiceRequestScope{Search: "Studio Mac"}},
		{"?search=%20Studio%20", nil, http.StatusOK, "", pkgcatalogue.SelfServiceRequestScope{Search: "Studio"}},
		{"?search=", nil, http.StatusBadRequest, "", pkgcatalogue.SelfServiceRequestScope{}},
		{"?search=%20%20", nil, http.StatusBadRequest, "", pkgcatalogue.SelfServiceRequestScope{}},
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

func TestMDMSelfServiceManagedRequestsStateFilterRoute(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		path       string
		query      string
		wantStatus int
		wantScope  pkgcatalogue.SelfServiceRequestScope
	}{
		{mdmSelfServiceRequestsPath, "?state=awaiting-approval", http.StatusOK, pkgcatalogue.SelfServiceRequestScope{State: pkgcatalogue.RequestStateFilterAwaitingApproval}},
		{mdmSelfServiceRequestsPath, "?state=other&search=Mac&cursor=abc", http.StatusOK, pkgcatalogue.SelfServiceRequestScope{State: pkgcatalogue.RequestStateFilterOther, Search: "Mac"}},
		{mdmSelfServiceRequestsPath, "?state=queued", http.StatusBadRequest, pkgcatalogue.SelfServiceRequestScope{}},
		{mdmSelfServiceRequestsPath, "?state=", http.StatusBadRequest, pkgcatalogue.SelfServiceRequestScope{}},
		{mdmStoreRequestsPath, "?state=awaiting-approval", http.StatusBadRequest, pkgcatalogue.SelfServiceRequestScope{}},
		{mdmStoreRequestsPath, "?state=other", http.StatusBadRequest, pkgcatalogue.SelfServiceRequestScope{}},
	} {
		service := &selfServiceRequestsService{}
		router := chi.NewRouter()
		if err := MountMDMPackageCatalogueRoutes(router, MDMPackageCatalogueRoutesConfig{Sessions: &catalogueRouteSessions{}, Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
			t.Fatal(err)
		}
		request := ownerEnrollmentRequest(http.MethodGet, tc.path+tc.query, "", bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32))
		request.Header.Del("Content-Type")
		request.Header.Del("Idempotency-Key")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != tc.wantStatus {
			t.Errorf("%s%s = %d %s, want %d", tc.path, tc.query, response.Code, response.Body, tc.wantStatus)
		}
		if tc.wantStatus == http.StatusOK && (len(service.scopes) != 1 || service.scopes[0] != tc.wantScope) {
			t.Errorf("%s%s scopes = %+v, want %+v", tc.path, tc.query, service.scopes, tc.wantScope)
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
	var managedNames []string
	for _, parameter := range get["parameters"].([]map[string]any) {
		managedNames = append(managedNames, parameter["name"].(string))
	}
	storeGet := document["paths"].(map[string]any)[mdmStoreRequestsPath].(map[string]any)["get"].(map[string]any)
	var storeNames []string
	for _, parameter := range storeGet["parameters"].([]map[string]any) {
		storeNames = append(storeNames, parameter["name"].(string))
	}
	for _, want := range []string{"search", "state"} {
		if !slices.Contains(managedNames, want) {
			t.Fatalf("managed parameters = %v, missing %s", managedNames, want)
		}
	}
	if !slices.Contains(storeNames, "search") || slices.Contains(storeNames, "state") {
		t.Fatalf("store parameters = %v", storeNames)
	}
}
